"""Centralized configuration loaded from .env with governance thresholds."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    execution_backend: str = os.getenv("EXECUTION_BACKEND", "local").lower()
    port: int = int(os.getenv("PORT", "8090"))
    database_path: Path = PROJECT_ROOT / os.getenv("DATABASE_PATH", "data/payguard_snowflake.db")
    database_url: str = os.getenv("DATABASE_URL", "").strip()
    pg_schema: str = os.getenv("PG_SCHEMA", "payguard").strip()
    auth_cookie_name: str = os.getenv("AUTH_COOKIE_NAME", "payguard_session").strip()
    auth_session_ttl: int = int(os.getenv("AUTH_SESSION_TTL_SECONDS", "604800"))
    public_origin: str = os.getenv("PUBLIC_ORIGIN", "http://127.0.0.1:8090").strip()
    production: bool = os.getenv("NODE_ENV", "").lower() == "production" or os.getenv("APP_ENV", "").lower() == "production"
    enable_demo_auth: bool = (
        os.getenv("ENABLE_DEMO_AUTH", "false").lower() == "true"
        and not (os.getenv("NODE_ENV", "").lower() == "production" or os.getenv("APP_ENV", "").lower() == "production")
    )
    allow_public_signup: bool = (
        os.getenv("ALLOW_PUBLIC_SIGNUP", "false" if (os.getenv("NODE_ENV", "").lower() == "production" or os.getenv("APP_ENV", "").lower() == "production") else "true").lower() == "true"
    )
    models_dir: Path = PROJECT_ROOT / "data" / "models"

    # Primary OpenAI-compatible LLM (e.g. Groq)
    llm_base_url: str = os.getenv("LLM_BASE_URL", "").strip()
    llm_model: str = os.getenv("LLM_MODEL", "").strip()
    llm_api_key: str = os.getenv("LLM_API_KEY", "").strip()

    # Fallback LLM providers
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()
    openrouter_api_key: str = os.getenv("OPENROUTER_API_KEY", "").strip()
    openrouter_model: str = os.getenv("OPENROUTER_MODEL", "").strip()

    # Optional Snowflake Production Connection
    snowflake_account: str = os.getenv("SNOWFLAKE_ACCOUNT", "").strip()
    snowflake_user: str = os.getenv("SNOWFLAKE_USER", "").strip()
    snowflake_password: str = os.getenv("SNOWFLAKE_PASSWORD", "").strip()
    snowflake_role: str = os.getenv("SNOWFLAKE_ROLE", "PAYGUARD_AI_ROLE").strip()
    snowflake_warehouse: str = os.getenv("SNOWFLAKE_WAREHOUSE", "PAYGUARD_WH").strip()
    snowflake_database: str = os.getenv("SNOWFLAKE_DATABASE", "PAYGUARD_DB").strip()
    snowflake_schema: str = os.getenv("SNOWFLAKE_SCHEMA", "ANALYTICS").strip()
    snowflake_cortex_model: str = os.getenv("SNOWFLAKE_CORTEX_MODEL", "claude-3-5-sonnet").strip()

    # Governance Promotion Gates
    gate_min_churn_f1: float = float(os.getenv("GATE_MIN_CHURN_F1", "0.75"))
    gate_min_churn_recall: float = float(os.getenv("GATE_MIN_CHURN_RECALL", "0.78"))
    gate_min_agent_routing_acc: float = float(os.getenv("GATE_MIN_AGENT_ROUTING_ACC", "0.85"))
    gate_min_fact_recall: float = float(os.getenv("GATE_MIN_FACT_RECALL", "1.0"))
    gate_min_faithfulness: float = float(os.getenv("GATE_MIN_FAITHFULNESS", "0.85"))


settings = Settings()
