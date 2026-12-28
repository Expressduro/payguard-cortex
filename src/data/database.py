"""Unified Database Client: Neon PostgreSQL (isolated `payguard` schema) + Local SQLite mirror.

Features:
- Strict read-only SQL guardrail for agent-generated queries (blocks DML/DDL, stacked queries,
  and unauthorized reads of auth_users / auth_sessions tables).
- Automatic schema isolation (`CREATE SCHEMA IF NOT EXISTS payguard; SET search_path TO payguard`).
- Transparent placeholder adaptation (`?` -> `%s` for PostgreSQL).
"""

from __future__ import annotations

import re
import sqlite3
import threading
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator


def _normalize_row(row: Any) -> dict[str, Any]:
    return {k: (float(v) if isinstance(v, Decimal) else v) for k, v in dict(row).items()}

from src.config import settings

FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|GRANT|REVOKE|MERGE|COPY|PUT|GET|CALL|EXEC|SET\s+ROLE|PG_SLEEP|PG_READ_FILE)\b",
    re.IGNORECASE,
)

FORBIDDEN_AGENT_TABLES = re.compile(
    r"\b(AUTH_USERS|AUTH_SESSIONS|PG_SHADOW|PG_AUTHID|INFORMATION_SCHEMA\.USER_PRIVILEGES|TWIGGY\.)\b",
    re.IGNORECASE,
)


class SQLSecurityError(ValueError):
    """Raised when an agent attempts non-read-only, destructive, or privileged SQL."""


def validate_readonly_sql(sql: str) -> str:
    """Validate that a SQL query is strictly a single read-only SELECT / WITH query."""
    cleaned = sql.strip().rstrip(";").strip()
    if not cleaned:
        raise SQLSecurityError("Empty SQL query.")
    if ";" in cleaned:
        raise SQLSecurityError("Multiple SQL statements are not allowed.")
    if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
        raise SQLSecurityError("Only SELECT or WITH (CTE) queries are permitted.")
    if FORBIDDEN_SQL_KEYWORDS.search(cleaned):
        raise SQLSecurityError("Forbidden write/DDL SQL keyword detected.")
    if FORBIDDEN_AGENT_TABLES.search(cleaned):
        raise SQLSecurityError("Access to authentication or cross-tenant tables is forbidden.")
    return cleaned


def _to_pg_placeholders(sql: str) -> str:
    """Convert `?` parameter markers to PostgreSQL `%s` placeholders."""
    return sql.replace("?", "%s")


class DatabaseClient:
    """Supports Neon PostgreSQL (`payguard` schema) and local SQLite mirror."""

    def __init__(
        self,
        db_path: Path | None = None,
        database_url: str | None = None,
        pg_schema: str | None = None,
    ) -> None:
        self.db_path = db_path or settings.database_path
        self.pg_schema = pg_schema or settings.pg_schema
        # Explicit db_path forces SQLite (for isolated pytest fixtures); otherwise honor Neon if configured
        if db_path is not None and database_url is None:
            self.database_url = ""
            self.backend = "local"
        else:
            self.database_url = database_url if database_url is not None else (
                settings.database_url if settings.execution_backend == "neon" else ""
            )
            self.backend = "neon" if self.database_url else "local"

        self._pg_lock = threading.Lock()
        self._pg_conn: Any = None
        if self.backend == "local":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        else:
            self._ensure_pg_schema()

    def _pg_conninfo(self) -> str:
        url = self.database_url
        if "sslmode=verify-full" in url and "sslrootcert=" not in url:
            try:
                import certifi

                ca_path = certifi.where().replace("\\", "/")
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}sslrootcert={ca_path}"
            except ImportError:
                pass
        return url

    def _ensure_pg_schema(self) -> None:
        import psycopg

        schema_ident = re.sub(r"[^a-zA-Z0-9_]", "", self.pg_schema) or "payguard"
        with psycopg.connect(self._pg_conninfo(), autocommit=True) as conn:
            conn.execute(f"CREATE SCHEMA IF NOT EXISTS {schema_ident}")

    def _get_pg_connection(self) -> Any:
        import psycopg
        from psycopg.rows import dict_row

        schema_ident = re.sub(r"[^a-zA-Z0-9_]", "", self.pg_schema) or "payguard"
        if self._pg_conn is None or self._pg_conn.closed:
            self._pg_conn = psycopg.connect(self._pg_conninfo(), row_factory=dict_row)
            self._pg_conn.execute(f"SET search_path TO {schema_ident}")
            self._pg_conn.commit()
        return self._pg_conn

    @contextmanager
    def connect(self) -> Iterator[Any]:
        if self.backend == "neon":
            with self._pg_lock:
                conn = self._get_pg_connection()
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    try:
                        conn.rollback()
                    except Exception:
                        self._pg_conn = None
                    raise
        else:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def execute_script(self, sql_script: str) -> None:
        if self.backend == "neon":
            statements = [s.strip() for s in sql_script.split(";") if s.strip()]
            with self.connect() as conn:
                for stmt in statements:
                    conn.execute(stmt)
        else:
            with self.connect() as conn:
                conn.executescript(sql_script)

    def execute_write(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.connect() as conn:
            if self.backend == "neon":
                pg_sql = _to_pg_placeholders(sql)
                cur = conn.execute(pg_sql, params)
                return cur.rowcount or 0
            cur = conn.execute(sql, params)
            if sql.lstrip().upper().startswith(("UPDATE", "DELETE")):
                return cur.rowcount or 0
            return cur.lastrowid or 0

    def executemany(self, sql: str, rows: list[tuple[Any, ...]]) -> None:
        if not rows:
            return
        with self.connect() as conn:
            if self.backend == "neon":
                pg_sql = _to_pg_placeholders(sql)
                with conn.cursor() as cur:
                    cur.executemany(pg_sql, rows)
            else:
                conn.executemany(sql, rows)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if self.backend == "neon":
                pg_sql = _to_pg_placeholders(sql)
                cur = conn.execute(pg_sql, params)
                return [_normalize_row(row) for row in cur.fetchall()]
            cur = conn.execute(sql, params)
            return [_normalize_row(row) for row in cur.fetchall()]

    def query_readonly(self, sql: str, max_rows: int = 100) -> list[dict[str, Any]]:
        """Execute agent-generated SQL with strict read-only validation and row cap."""
        safe_sql = validate_readonly_sql(sql)
        if not re.search(r"\bLIMIT\s+\d+", safe_sql, re.IGNORECASE):
            safe_sql = f"{safe_sql} LIMIT {max_rows}"
        with self.connect() as conn:
            if self.backend == "neon":
                conn.execute("SET TRANSACTION READ ONLY")
                cur = conn.execute(safe_sql)
                return [_normalize_row(row) for row in cur.fetchall()]
            conn.execute("PRAGMA query_only = ON")
            cur = conn.execute(safe_sql)
            return [_normalize_row(row) for row in cur.fetchall()]

    def ping(self) -> bool:
        try:
            self.query("SELECT 1 AS ok")
            return True
        except Exception:
            return False


db = DatabaseClient()
