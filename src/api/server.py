"""Production FastAPI Server for PayGuard Cortex AI.

Security & Architecture:
- Argon2id authentication + SHA-256 session tokens (HTTP-only SameSite=Strict cookie + Bearer)
- Role-Based Access Control (vp_finance [Checker], ai_engineer [Maker], risk_analyst [Reader])
- Maker-Checker separation of duties on HITL commercial concessions
- Security Headers Middleware (CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy, no-store)
- Origin / Sec-Fetch-Site CSRF protection & sliding-window rate limiting
- Mounted JSON-RPC 2.0 MCP Server (`/mcp`)
- Neon PostgreSQL (`payguard` isolated schema) with automatic SQLite fallback
"""

from __future__ import annotations

import hmac
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from evals.run_eval import run_full_evaluation
from src.agents.orchestrator import BrainOrchestrator
from src.auth.security import (
    AuthUser,
    DEMO_USERS,
    authenticate_user,
    extract_token_from_request,
    get_current_user,
    issue_session,
    rate_limiter,
    require_roles,
    revoke_session,
    seed_demo_users,
    signup_user,
)
from src.config import PROJECT_ROOT, settings
from src.data.database import db
from src.data.generator import ensure_schema_non_destructive
from src.governance.guardrails import compute_intent_hash, log_audit_trace, verify_audit_chain
from src.mcp.server import PayGuardMCPHandler
from src.ml.churn_model import ChurnModelPipeline


class SignupRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=10, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=80)
    role: str = Field(default="risk_analyst")


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class DemoLoginRequest(BaseModel):
    role: str = Field(..., pattern="^(vp_finance|ai_engineer|risk_analyst)$")


class AgentQueryRequest(BaseModel):
    query: str = Field(..., min_length=3, max_length=2000)
    use_llm: bool = True


class WhatIfRequest(BaseModel):
    account_id: str
    failure_rate_last_30d: float | None = None
    open_p1_tickets: float | None = None
    vol_velocity_pct: float | None = None


class HITLDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVED|REJECTED)$")
    reviewer_notes: str = ""


def _ensure_startup_ready() -> None:
    """Non-destructive startup check: NEVER drops or wipes existing tables."""
    ensure_schema_non_destructive(database=db)
    if settings.enable_demo_auth:
        seed_demo_users(database=db)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _ensure_startup_ready()
    # Pre-warm Cortex Search TF-IDF index in memory if documents exist
    orchestrator.search_engine.refresh_index()
    yield


app = FastAPI(
    title="PayGuard Cortex AI — Bottomline B2B Payment Intelligence",
    version="2.0.0",
    lifespan=lifespan,
)

orchestrator = BrainOrchestrator(database=db, use_llm=True)
ml_pipeline = ChurnModelPipeline(database=db)
mcp_handler = PayGuardMCPHandler(database=db)

ALLOWED_ORIGINS = {
    f"http://127.0.0.1:{settings.port}",
    f"http://localhost:{settings.port}",
    settings.public_origin,
}


@app.middleware("http")
async def security_headers_and_csrf_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "127.0.0.1"

    # Origin & Sec-Fetch-Site CSRF check for mutating API requests (cookie-based)
    if request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "DELETE", "PATCH"}:
        origin = request.headers.get("origin")
        if origin and origin not in ALLOWED_ORIGINS:
            return JSONResponse(status_code=403, content={"detail": "Origin rejected by CSRF policy."})
        if request.headers.get("sec-fetch-site") == "cross-site" and not request.headers.get("authorization"):
            return JSONResponse(status_code=403, content={"detail": "Cross-site request rejected."})

    # Sliding-window rate limit (stricter on auth endpoints)
    try:
        if request.url.path.startswith("/api/auth/"):
            rate_limiter.check(f"auth:{client_ip}", limit=60)
        elif request.url.path.startswith("/api/") or request.url.path == "/mcp":
            rate_limiter.check(f"api:{client_ip}", limit=400)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    response = await call_next(request)

    # Helmet-equivalent production security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'"
    )
    if request.url.path.startswith("/api/") or request.url.path == "/mcp":
        response.headers["Cache-Control"] = "no-store"
    return response


def _set_session_cookie(response: Response, raw_token: str) -> None:
    cookie_name = "__Host-payguard" if settings.production else settings.auth_cookie_name
    response.set_cookie(
        key=cookie_name,
        value=raw_token,
        httponly=True,
        samesite="strict",
        secure=settings.production,
        max_age=settings.auth_session_ttl,
        path="/",
    )


def _current_user_dep(request: Request) -> AuthUser:
    return get_current_user(request, database=db)


# ---------------- PUBLIC HEALTH & LANDING TELEMETRY ----------------

@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "payguard-cortex",
        "version": "2.0.0",
        "backend": db.backend,
        "db_healthy": db.ping(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/public/stats")
def public_landing_stats() -> dict[str, Any]:
    """Non-sensitive aggregate telemetry for the landing page (never fabricates readiness metrics)."""
    acc_cnt = db.query("SELECT COUNT(*) AS c, COALESCE(SUM(arr_usd),0) AS arr FROM GOLD_ACCOUNT_FEATURES")[0]
    risk_cnt = db.query(
        """
        SELECT COALESCE(SUM(p.arr_at_risk_usd),0) AS risk
        FROM ML_CHURN_PREDICTIONS p
        JOIN ML_MODEL_REGISTRY r ON p.model_version = r.model_version
        WHERE r.status = 'PRODUCTION'
        """
    )[0]
    ev = db.query(
        "SELECT promotion_gate_status, ml_roc_auc, avg_faithfulness, adversarial_pass_rate FROM GOVERNANCE_EVAL_RUNS ORDER BY executed_at DESC LIMIT 1"
    )
    chain = verify_audit_chain(database=db)
    has_eval = bool(ev)
    return {
        "backend": db.backend,
        "accounts_monitored": int(acc_cnt["c"]),
        "total_arr_usd": round(float(acc_cnt["arr"]), 2),
        "arr_at_risk_usd": round(float(risk_cnt["risk"]), 2),
        "gate_status": ev[0]["promotion_gate_status"] if has_eval else "NOT_EVALUATED",
        "ml_roc_auc": float(ev[0]["ml_roc_auc"]) if has_eval else None,
        "avg_faithfulness": float(ev[0]["avg_faithfulness"]) if has_eval else None,
        "adversarial_pass_rate": float(ev[0]["adversarial_pass_rate"]) if has_eval else None,
        "audit_chain_valid": chain["valid"],
        "audit_records": chain["records_verified"],
    }


# ---------------- ENTERPRISE AUTH ENDPOINTS (ARGON2ID + SESSIONS) ----------------

@app.post("/api/auth/signup")
def api_signup(req: SignupRequest, response: Response) -> dict[str, Any]:
    if not settings.allow_public_signup:
        raise HTTPException(
            status_code=403,
            detail="Public signup is disabled in this environment. Contact your organization admin.",
        )
    # Public registration strictly enforces least privilege (`risk_analyst`, portfolio=`NONE`)
    user = signup_user(
        req.email, req.password, req.full_name, req.role, database=db, allow_privileged_role=False
    )
    token = issue_session(user.user_id, kind="session", database=db)
    _set_session_cookie(response, token)
    return {"user": user.__dict__, "backend": db.backend}


@app.post("/api/auth/login")
def api_login(req: LoginRequest, response: Response) -> dict[str, Any]:
    user = authenticate_user(req.email, req.password, database=db)
    token = issue_session(user.user_id, kind="session", database=db)
    _set_session_cookie(response, token)
    return {"user": user.__dict__, "backend": db.backend}


@app.post("/api/auth/demo-login")
def api_demo_login(req: DemoLoginRequest, response: Response) -> dict[str, Any]:
    """One-click demo role login — strictly gated by ENABLE_DEMO_AUTH=true and disabled in production."""
    if not settings.enable_demo_auth:
        raise HTTPException(
            status_code=403,
            detail="Demo login is disabled. Authenticate with enterprise credentials via /api/auth/login.",
        )
    seed_demo_users(database=db)
    demo = next((u for u in DEMO_USERS if u[3] == req.role), None)
    if not demo:
        raise HTTPException(status_code=400, detail="Unknown demo role.")
    user = authenticate_user(demo[1], demo[5], database=db)
    token = issue_session(user.user_id, kind="session", database=db)
    _set_session_cookie(response, token)
    return {"user": user.__dict__, "backend": db.backend}


@app.post("/api/auth/token")
def api_issue_mcp_token(req: LoginRequest) -> dict[str, Any]:
    """Issue a Bearer token for external MCP clients or CI/CD eval pipelines."""
    user = authenticate_user(req.email, req.password, database=db)
    token = issue_session(user.user_id, kind="mcp_bearer", database=db)
    return {"token": token, "token_type": "Bearer", "user": user.__dict__}


@app.post("/api/auth/logout")
def api_logout(request: Request, response: Response) -> dict[str, Any]:
    raw_token = extract_token_from_request(request)
    if raw_token:
        revoke_session(raw_token, database=db)
    cookie_name = "__Host-payguard" if settings.production else settings.auth_cookie_name
    response.delete_cookie(cookie_name, path="/")
    response.delete_cookie(settings.auth_cookie_name, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def api_me(user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    return {"user": user.__dict__, "backend": db.backend}


# ---------------- PROTECTED FINTECH AI & GOVERNANCE ENDPOINTS ----------------

@app.get("/api/radar/accounts")
def get_risk_radar(limit: int = 30, user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    regions = user.region_list()
    # Unenrolled users (`allowed_regions == 'NONE'`) see zero customer accounts until granted portfolio access
    if regions is not None and len(regions) == 0:
        return {
            "kpis": {
                "total_accounts": 0,
                "total_arr_usd": 0.0,
                "total_arr_at_risk_usd": 0.0,
                "critical_accounts": 0,
                "active_anomalies": 0,
                "urgent_notice_windows": 0,
            },
            "accounts": [],
            "viewer_role": user.role,
            "portfolio_scope": "NONE",
        }

    base_sql = """
        SELECT f.account_id, f.account_name, f.industry, f.tier, f.region, f.primary_rail,
               f.csm_owner, f.arr_usd, f.renewal_date, f.days_to_renewal, f.notice_window_days,
               f.days_to_notice_deadline, f.vol_last_30d_usd, f.vol_velocity_pct,
               f.failure_rate_last_30d, f.open_p1_tickets, f.has_fee_dispute,
               p.churn_probability, p.churn_risk_tier, p.arr_at_risk_usd,
               p.expansion_probability, p.top_risk_drivers_json
        FROM GOLD_ACCOUNT_FEATURES f
        JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id
        JOIN ML_MODEL_REGISTRY r ON p.model_version = r.model_version
        WHERE r.status = 'PRODUCTION'
    """
    params: tuple[Any, ...] = ()
    if regions is not None:
        placeholders = ",".join("?" for _ in regions)
        base_sql += f" AND f.region IN ({placeholders})"
        params = tuple(regions)
    base_sql += " ORDER BY p.arr_at_risk_usd DESC"

    rows = db.query(base_sql, params)
    allowed_acc_ids = {r["account_id"] for r in rows}
    anomalies = [
        a for a in db.query("SELECT * FROM ML_ANOMALY_ALERTS ORDER BY ABS(z_score) DESC")
        if a["account_id"] in allowed_acc_ids
    ]
    anomalies_by_acc: dict[str, list[dict[str, Any]]] = {}
    for a in anomalies:
        anomalies_by_acc.setdefault(a["account_id"], []).append(a)

    enriched = []
    for r in rows[:limit]:
        item = dict(r)
        item["top_risk_drivers"] = json.loads(item.pop("top_risk_drivers_json", "[]"))
        item["anomalies"] = anomalies_by_acc.get(item["account_id"], [])
        enriched.append(item)

    total_arr = sum(float(r["arr_usd"]) for r in rows)
    total_arr_at_risk = sum(float(r["arr_at_risk_usd"]) for r in rows)
    critical_count = sum(1 for r in rows if r["churn_risk_tier"] == "CRITICAL")
    urgent_notice = sum(
        1
        for r in rows
        if int(r["days_to_notice_deadline"]) <= 30 and r["churn_risk_tier"] in ("CRITICAL", "HIGH")
    )

    return {
        "kpis": {
            "total_accounts": len(rows),
            "total_arr_usd": round(total_arr, 2),
            "total_arr_at_risk_usd": round(total_arr_at_risk, 2),
            "critical_accounts": critical_count,
            "active_anomalies": len(anomalies),
            "urgent_notice_windows": urgent_notice,
        },
        "accounts": enriched,
        "viewer_role": user.role,
        "portfolio_scope": user.allowed_regions,
    }


@app.post("/api/agent/query")
async def query_agent(req: AgentQueryRequest, user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    resp = await orchestrator.handle_query(
        req.query,
        use_llm=req.use_llm,
        actor_email=user.email,
        actor_role=user.role,
    )
    return resp.model_dump()


@app.post("/api/ml/what-if")
def run_what_if(req: WhatIfRequest, user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    regions = user.region_list()
    if regions is not None:
        acc_rows = db.query("SELECT region FROM GOLD_ACCOUNT_FEATURES WHERE account_id = ?", (req.account_id,))
        if not acc_rows or acc_rows[0]["region"] not in regions:
            raise HTTPException(
                status_code=403,
                detail=f"Account {req.account_id} is outside your authorized portfolio scope ({user.allowed_regions}).",
            )
    overrides: dict[str, float] = {}
    if req.failure_rate_last_30d is not None:
        overrides["failure_rate_last_30d"] = req.failure_rate_last_30d
    if req.open_p1_tickets is not None:
        overrides["open_p1_tickets"] = req.open_p1_tickets
    if req.vol_velocity_pct is not None:
        overrides["vol_velocity_pct"] = req.vol_velocity_pct
    try:
        return ml_pipeline.simulate_what_if(req.account_id, overrides)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/api/governance/dashboard")
def governance_dashboard(user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    models = db.query("SELECT * FROM ML_MODEL_REGISTRY ORDER BY registered_at DESC")
    for m in models:
        m["feature_importance"] = json.loads(m.pop("feature_importance_json", "{}"))
    eval_runs = db.query("SELECT * FROM GOVERNANCE_EVAL_RUNS ORDER BY executed_at DESC LIMIT 15")
    for e in eval_runs:
        e["gate_reasons"] = json.loads(e.pop("gate_reasons_json", "[]"))
    chain = verify_audit_chain(database=db)

    # RBAC Scoping: risk_analyst receives aggregate metrics only; audit_log & HITL require elevated roles
    can_view_sensitive = user.role in {"vp_finance", "ai_engineer"}
    audit_log = (
        db.query("SELECT * FROM GOVERNANCE_AUDIT_LOG ORDER BY seq_no DESC LIMIT 40")
        if can_view_sensitive
        else []
    )
    hitl_queue = (
        db.query("SELECT * FROM GOVERNANCE_HITL_QUEUE ORDER BY created_at DESC LIMIT 30")
        if can_view_sensitive
        else []
    )
    return {
        "backend": db.backend,
        "viewer": user.__dict__,
        "rbac_scoped": not can_view_sensitive,
        "audit_chain": chain,
        "model_registry": models,
        "eval_runs": eval_runs,
        "audit_log": audit_log,
        "hitl_queue": hitl_queue,
    }


@app.get("/api/governance/audit/verify")
def verify_sox_audit_chain(user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    require_roles(user, {"vp_finance", "ai_engineer"})
    return verify_audit_chain(database=db)


@app.post("/api/governance/hitl/{action_id}/decision")
def hitl_decision(
    action_id: str,
    req: HITLDecisionRequest,
    user: AuthUser = Depends(_current_user_dep),
) -> dict[str, Any]:
    # Maker-Checker Enforcement: only vp_finance can approve/reject, never self-approve, and intent_hash must verify
    require_roles(user, {"vp_finance"})
    existing = db.query("SELECT * FROM GOVERNANCE_HITL_QUEUE WHERE action_id = ?", (action_id,))
    if not existing:
        raise HTTPException(status_code=404, detail=f"HITL action {action_id} not found.")
    row = existing[0]
    if row.get("status") != "PENDING_REVIEW":
        raise HTTPException(
            status_code=409,
            detail=f"Action {action_id} is already finalized with status '{row.get('status')}'.",
        )
    if row.get("created_by") == user.email:
        raise HTTPException(
            status_code=403,
            detail="Maker-Checker Violation: You cannot approve or reject a concession you drafted.",
        )

    expected_hash = compute_intent_hash(
        str(row["account_id"]),
        str(row["recommended_concession"]),
        float(row["arr_at_risk_usd"]),
        str(row["created_by"]),
    )
    if not hmac.compare_digest(expected_hash, str(row.get("intent_hash") or "")):
        raise HTTPException(
            status_code=409,
            detail="Cryptographic Intent Hash Mismatch: Proposal payload was tampered with after Maker submission.",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    # Single atomic transaction: conditional HITL state transition + SOX hash-chained audit insert
    update_sql = """
        UPDATE GOVERNANCE_HITL_QUEUE
        SET status = ?, reviewed_by = ?, reviewer_notes = ?, reviewed_at = ?
        WHERE action_id = ? AND status = 'PENDING_REVIEW'
    """
    if db.backend == "neon":
        update_sql = update_sql.replace("?", "%s")

    with db.connect() as conn:
        cur = conn.execute(
            update_sql,
            (req.decision, user.email, req.reviewer_notes, now_iso, action_id),
        )
        if (cur.rowcount or 0) == 0:
            raise HTTPException(
                status_code=409,
                detail=f"Action {action_id} was concurrently finalized by another Checker.",
            )
        decision_hash = log_audit_trace(
            trace_id=f"HITLDEC-{uuid.uuid4().hex[:8].upper()}",
            user_query=f"HITL {req.decision} for {action_id} ({row['account_id']})",
            sanitized_query=f"HITL {req.decision} for {action_id} ({row['account_id']})",
            intent="hitl_checker_decision",
            agents_invoked=["MakerCheckerGate"],
            sql_queries=[],
            citations_count=0,
            faithfulness_score=1.0,
            pii_redacted_count=0,
            latency_ms=1,
            llm_provider="deterministic-policy",
            status=req.decision,
            actor_email=user.email,
            actor_role=user.role,
            threat_category="CLEAN",
            database=db,
            conn=conn,
        )
    return {
        "action_id": action_id,
        "status": req.decision,
        "reviewed_by": user.email,
        "reviewed_at": now_iso,
        "intent_hash_verified": True,
        "audit_record_hash": decision_hash[:16],
    }


@app.post("/api/evals/run")
async def trigger_eval(user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    require_roles(user, {"vp_finance", "ai_engineer"})
    return await run_full_evaluation(database=db, use_llm=False)


# ---------------- STREAMABLE JSON-RPC 2.0 MCP SERVER ENDPOINT ----------------

@app.post("/mcp")
async def mcp_endpoint(request: Request, user: AuthUser = Depends(_current_user_dep)) -> dict[str, Any]:
    payload = await request.json()
    return await mcp_handler.handle_rpc(payload, actor_email=user.email, actor_role=user.role)


# ---------------- MOTION-GRAPHICS FRONTEND ----------------

PUBLIC_DIR = PROJECT_ROOT / "public"
if PUBLIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(PUBLIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(PUBLIC_DIR / "index.html"))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("src.api.server:app", host="127.0.0.1", port=settings.port, reload=False)
