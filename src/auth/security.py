"""Argon2id Authentication, SHA-256 Session Management, RBAC & Rate Limiting.

Mirrors and extends the security architecture from twiggy-genie:
- Argon2id (memory_cost=19456, time_cost=2, parallelism=1) with timing-padding dummy verify
- SHA-256 hashed session tokens in AUTH_SESSIONS (HTTP-only SameSite=Strict cookie + Bearer token)
- Role-Based Access Control (vp_finance [Checker], ai_engineer [Maker], risk_analyst [Reader])
- Sliding-window rate limiter + Security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy)
"""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException, Request

from src.config import settings
from src.data.database import DatabaseClient, db

_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_DUMMY_HASH = _hasher.hash("payguard-timing-padding-secret-key")

VALID_ROLES = {"vp_finance", "ai_engineer", "risk_analyst"}

DEMO_USERS = [
    ("USR-VPFIN01", "vp.finance@bottomline.demo", "Elena Vance (VP Finance — Checker)", "vp_finance", "ALL", "PayGuard#VP2026!"),
    ("USR-AIENG01", "ai.engineer@bottomline.demo", "Arjun Mehta (Forward-Deployed AI Eng)", "ai_engineer", "ALL", "PayGuard#Eng2026!"),
    ("USR-RISKA01", "risk.analyst@bottomline.demo", "Clara Sterling (Treasury Risk Analyst — US-East)", "risk_analyst", "US-East", "PayGuard#Risk2026!"),
]


@dataclass
class AuthUser:
    user_id: str
    email: str
    full_name: str
    role: str
    allowed_regions: str = "NONE"

    def region_list(self) -> list[str] | None:
        """Return None for full portfolio ('ALL'), [] for unenrolled ('NONE'), or explicit region list."""
        val = (self.allowed_regions or "NONE").strip()
        if val.upper() == "ALL":
            return None
        if val.upper() == "NONE" or not val:
            return []
        return [r.strip() for r in val.split(",") if r.strip()]


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    target = password_hash or _DUMMY_HASH
    try:
        ok = _hasher.verify(target, password)
        return ok and password_hash is not None
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def token_digest(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def seed_demo_users(database: DatabaseClient | None = None) -> int:
    target_db = database or db
    now_iso = datetime.now(timezone.utc).isoformat()
    created = 0
    for uid, email, name, role, regions, pwd in DEMO_USERS:
        existing = target_db.query("SELECT user_id FROM AUTH_USERS WHERE email = ?", (email,))
        if not existing:
            target_db.execute_write(
                "INSERT INTO AUTH_USERS (user_id, email, full_name, role, allowed_regions, password_hash, created_at) VALUES (?,?,?,?,?,?,?)",
                (uid, email, name, role, regions, hash_password(pwd), now_iso),
            )
            created += 1
        else:
            target_db.execute_write(
                "UPDATE AUTH_USERS SET allowed_regions = ? WHERE email = ? AND (allowed_regions IS NULL OR allowed_regions = 'NONE')",
                (regions, email),
            )
    return created


def signup_user(
    email: str,
    password: str,
    full_name: str,
    role: str = "risk_analyst",
    database: DatabaseClient | None = None,
    allow_privileged_role: bool = False,
    allowed_regions: str = "NONE",
) -> AuthUser:
    """Create a user account. Public signup ALWAYS enforces least-privilege (`risk_analyst`, portfolio=`NONE`)."""
    target_db = database or db
    clean_email = email.strip().lower()
    if len(password) < 10 or len(password) > 128:
        raise HTTPException(status_code=400, detail="Password must be between 10 and 128 characters.")
    if allow_privileged_role:
        safe_role = role if role in VALID_ROLES else "risk_analyst"
        safe_regions = allowed_regions
    else:
        if role not in ("", "risk_analyst"):
            raise HTTPException(
                status_code=403,
                detail="Public signup cannot assign privileged roles. Accounts are provisioned as 'risk_analyst'.",
            )
        safe_role = "risk_analyst"
        safe_regions = "NONE"  # Zero customer portfolio access until org admin enrolls user
    existing = target_db.query("SELECT user_id FROM AUTH_USERS WHERE email = ?", (clean_email,))
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    uid = f"USR-{uuid.uuid4().hex[:8].upper()}"
    now_iso = datetime.now(timezone.utc).isoformat()
    target_db.execute_write(
        "INSERT INTO AUTH_USERS (user_id, email, full_name, role, allowed_regions, password_hash, created_at) VALUES (?,?,?,?,?,?,?)",
        (uid, clean_email, full_name.strip()[:80], safe_role, safe_regions, hash_password(password), now_iso),
    )
    return AuthUser(
        user_id=uid,
        email=clean_email,
        full_name=full_name.strip()[:80],
        role=safe_role,
        allowed_regions=safe_regions,
    )


def authenticate_user(
    email: str,
    password: str,
    database: DatabaseClient | None = None,
) -> AuthUser:
    target_db = database or db
    clean_email = email.strip().lower()
    rows = target_db.query(
        "SELECT user_id, email, full_name, role, allowed_regions, password_hash FROM AUTH_USERS WHERE email = ?",
        (clean_email,),
    )
    user = rows[0] if rows else None
    if not verify_password(user["password_hash"] if user else None, password) or not user:
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    return AuthUser(
        user_id=user["user_id"],
        email=user["email"],
        full_name=user["full_name"],
        role=user["role"],
        allowed_regions=str(user.get("allowed_regions") or "NONE"),
    )


def issue_session(
    user_id: str,
    kind: str = "session",
    ttl_seconds: int | None = None,
    database: DatabaseClient | None = None,
) -> str:
    target_db = database or db
    raw_token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=ttl_seconds or settings.auth_session_ttl)
    target_db.execute_write(
        "INSERT INTO AUTH_SESSIONS (token_digest, user_id, kind, expires_at, created_at) VALUES (?,?,?,?,?)",
        (token_digest(raw_token), user_id, kind, exp.isoformat(), now.isoformat()),
    )
    return raw_token


def revoke_session(raw_token: str, database: DatabaseClient | None = None) -> None:
    target_db = database or db
    target_db.execute_write("DELETE FROM AUTH_SESSIONS WHERE token_digest = ?", (token_digest(raw_token),))


def resolve_user_from_token(raw_token: str, database: DatabaseClient | None = None) -> AuthUser | None:
    if not raw_token:
        return None
    target_db = database or db
    rows = target_db.query(
        """
        SELECT u.user_id, u.email, u.full_name, u.role, u.allowed_regions, s.expires_at
        FROM AUTH_SESSIONS s
        JOIN AUTH_USERS u ON u.user_id = s.user_id
        WHERE s.token_digest = ?
        """,
        (token_digest(raw_token),),
    )
    if not rows:
        return None
    row = rows[0]
    if datetime.fromisoformat(row["expires_at"]) <= datetime.now(timezone.utc):
        return None
    return AuthUser(
        user_id=row["user_id"],
        email=row["email"],
        full_name=row["full_name"],
        role=row["role"],
        allowed_regions=str(row.get("allowed_regions") or "NONE"),
    )


def extract_token_from_request(request: Request) -> str | None:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    cookie_name = "__Host-payguard" if settings.production else settings.auth_cookie_name
    return request.cookies.get(cookie_name) or request.cookies.get(settings.auth_cookie_name)


def get_current_user(request: Request, database: DatabaseClient | None = None) -> AuthUser:
    raw_token = extract_token_from_request(request)
    user = resolve_user_from_token(raw_token or "", database=database)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required. Please sign in.")
    return user


def require_roles(user: AuthUser, allowed_roles: set[str]) -> None:
    if user.role not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail=f"Role '{user.role}' is not authorized for this action. Required: {sorted(allowed_roles)}.",
        )


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter (60s window)."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        q = self._buckets[key]
        while q and (now - q[0]) > window_seconds:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Please retry in a minute.")
        q.append(now)


rate_limiter = SlidingWindowRateLimiter()
