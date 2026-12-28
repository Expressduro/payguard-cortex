"""PayGuard Cortex Model Context Protocol (MCP) Server.

Exposes PayGuard's governed financial AI tools over:
1. Streamable JSON-RPC 2.0 HTTP endpoint (`/mcp` mounted in FastAPI, protected by Bearer/Session Auth)
2. Standalone `stdio` transport (`python -m src.mcp.server`) for Claude Desktop / Cursor / Antigravity
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from src.agents.orchestrator import BrainOrchestrator
from src.data.database import DatabaseClient, db
from src.governance.guardrails import redact_pii, sanitize_rag_document, verify_audit_chain
from src.ml.churn_model import ChurnModelPipeline
from src.search.cortex_search import CortexSearchEngine

MCP_PROTOCOL_VERSION = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "payguard_query_brain",
        "description": "Invoke the PayGuard Multi-Agent Brain Orchestrator across SQL, Snowpark ML, Anomaly Alerts, and MSA Contracts with OWASP LLM/Agentic firewall and SOX audit logging.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Natural language B2B payment retention, anomaly, or contract question."},
                "use_llm": {"type": "boolean", "default": True},
            },
            "required": ["query"],
        },
    },
    {
        "name": "payguard_risk_radar",
        "description": "Read-only query returning top enterprise B2B payment accounts ranked by Expected ARR at Risk, churn probability, and renewal notice deadlines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "payguard_what_if_sim",
        "description": "Run a live Snowpark ML what-if simulation to calculate ARR saved if an account's settlement failure rate, P1 tickets, or volume velocity improves.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "description": "Account ID (e.g., ACC-1001)."},
                "failure_rate_last_30d": {"type": "number", "description": "Simulated 30d failure rate (e.g., 0.008 for 0.8%)."},
                "open_p1_tickets": {"type": "number", "description": "Simulated open P1 ticket count."},
                "vol_velocity_pct": {"type": "number", "description": "Simulated 30d volume velocity (e.g., 0.05 for +5%)."},
            },
            "required": ["account_id"],
        },
    },
    {
        "name": "payguard_contract_search",
        "description": "Governed Cortex Search over MSA contracts, SLA addendums, fee schedules, and P1 support tickets with automatic PCI/PII redaction and indirect prompt injection neutralization.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "account_id": {"type": "string", "description": "Optional account ID filter."},
                "top_k": {"type": "integer", "default": 5, "minimum": 1, "maximum": 15},
            },
            "required": ["query"],
        },
    },
    {
        "name": "payguard_verify_audit_chain",
        "description": "Cryptographically verify the SHA-256 hash-chained SOX/PCI-DSS Governance Audit Ledger for tamper detection.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "payguard_list_hitl_queue",
        "description": "List pending Maker-Checker Human-in-the-Loop commercial concession approvals with cryptographic intent hashes.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class PayGuardMCPHandler:
    """JSON-RPC 2.0 MCP Server handler backed by PayGuard Cortex."""

    def __init__(self, database: DatabaseClient | None = None) -> None:
        self.db = database or db
        self.orchestrator = BrainOrchestrator(database=self.db, use_llm=True)
        self.ml = ChurnModelPipeline(database=self.db)
        self.search = CortexSearchEngine(database=self.db)

    async def handle_rpc(
        self,
        payload: dict[str, Any],
        actor_email: str = "mcp-client@payguard.ai",
        actor_role: str = "ai_engineer",
    ) -> dict[str, Any]:
        req_id = payload.get("id")
        method = payload.get("method", "")
        params = payload.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "payguard-cortex-mcp", "version": "2.0.0"},
                },
            }

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                data = await self._call_tool(name, args, actor_email, actor_role)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                        "structuredContent": data,
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Tool error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    async def _call_tool(
        self, name: str, args: dict[str, Any], actor_email: str, actor_role: str
    ) -> dict[str, Any]:
        if name == "payguard_query_brain":
            resp = await self.orchestrator.handle_query(
                str(args["query"]),
                use_llm=bool(args.get("use_llm", True)),
                actor_email=actor_email,
                actor_role=actor_role,
            )
            return resp.model_dump()

        if name == "payguard_risk_radar":
            limit = min(50, max(1, int(args.get("limit", 10))))
            rows = self.db.query(
                f"""
                SELECT f.account_id, f.account_name, f.tier, f.primary_rail, f.arr_usd,
                       p.churn_probability, p.churn_risk_tier, p.arr_at_risk_usd,
                       f.days_to_renewal, f.days_to_notice_deadline
                FROM GOLD_ACCOUNT_FEATURES f
                JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id
                ORDER BY p.arr_at_risk_usd DESC
                LIMIT {limit}
                """
            )
            return {"accounts": rows, "count": len(rows)}

        if name == "payguard_what_if_sim":
            overrides = {
                k: float(args[k])
                for k in ("failure_rate_last_30d", "open_p1_tickets", "vol_velocity_pct")
                if k in args and args[k] is not None
            }
            return self.ml.simulate_what_if(str(args["account_id"]), overrides)

        if name == "payguard_contract_search":
            acc_filter = [str(args["account_id"])] if args.get("account_id") else None
            hits = self.search.search(
                query=str(args["query"]),
                account_ids=acc_filter,
                top_k=min(15, max(1, int(args.get("top_k", 5)))),
            )
            sanitized_hits = []
            for h in hits:
                d = h.to_dict()
                clean_text, n_pii = redact_pii(d["content"])
                clean_text, n_inj = sanitize_rag_document(clean_text)
                d["content"] = clean_text
                d["pii_redacted"] = n_pii
                d["indirect_injection_neutralized"] = n_inj
                sanitized_hits.append(d)
            return {"hits": sanitized_hits}

        if name == "payguard_verify_audit_chain":
            if actor_role not in {"vp_finance", "ai_engineer"}:
                raise PermissionError(f"Role '{actor_role}' is not authorized to verify the SOX audit ledger.")
            return verify_audit_chain(database=self.db)

        if name == "payguard_list_hitl_queue":
            if actor_role not in {"vp_finance", "ai_engineer"}:
                raise PermissionError(f"Role '{actor_role}' is not authorized to access the Maker-Checker HITL queue.")
            rows = self.db.query("SELECT * FROM GOVERNANCE_HITL_QUEUE ORDER BY created_at DESC LIMIT 20")
            return {"queue": rows, "count": len(rows)}

        raise ValueError(f"Unknown MCP tool: {name}")


async def _stdio_loop() -> None:
    handler = PayGuardMCPHandler()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = await handler.handle_rpc(req, actor_email="stdio-mcp@payguard.ai", actor_role="ai_engineer")
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(_stdio_loop())
