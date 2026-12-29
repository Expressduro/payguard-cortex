"""Five Domain Specialist Agents orchestrated by the Brain Orchestrator.

1. CortexAnalystAgent    — Governed NL-to-SQL over Semantic Model (read-only validated)
2. CortexSearchAgent     — Hybrid Contract & Support Ticket RAG with PII redaction
3. RiskMLAgent           — Snowpark ML Churn/Expansion scoring, Anomaly Alerts & What-If Sim
4. ActionReportingAgent  — Executive Retention Briefs + HITL Approval Queue submission
5. GovernanceCriticAgent — Reflection gate: faithfulness scoring, citation audit & PII check
"""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from src.agents.models import GovernanceVerdict, SpecialistResult
from src.config import PROJECT_ROOT
from src.data.database import DatabaseClient, SQLSecurityError, db
from src.governance.guardrails import (
    check_canary_leak,
    compute_intent_hash,
    redact_pii,
    sanitize_rag_document,
)
from src.ml.churn_model import ChurnModelPipeline
from src.search.cortex_search import CortexSearchEngine

SEMANTIC_MODEL_PATH = PROJECT_ROOT / "snowflake" / "semantic_models" / "payguard_payments.yaml"


class CortexAnalystAgent:
    """Structured SQL specialist governed by the Cortex Analyst Semantic Model."""

    def __init__(self, database: DatabaseClient | None = None) -> None:
        self.db = database or db
        self.semantic_model = self._load_semantic_model()

    @staticmethod
    def _load_semantic_model() -> dict[str, Any]:
        if SEMANTIC_MODEL_PATH.exists():
            return yaml.safe_load(SEMANTIC_MODEL_PATH.read_text(encoding="utf-8")) or {}
        return {}

    def run(self, query: str, target_accounts: list[str]) -> SpecialistResult:
        t0 = time.perf_counter()
        sql = self._select_governed_sql(query, target_accounts)
        try:
            rows = self.db.query_readonly(sql, max_rows=25)
            latency = int((time.perf_counter() - t0) * 1000)
            summary = f"Executed governed semantic SQL returning {len(rows)} rows."
            return SpecialistResult(
                agent="CortexAnalystAgent",
                status="ok",
                latency_ms=latency,
                summary=summary,
                sql_executed=sql,
                rows=rows,
            )
        except SQLSecurityError as exc:
            return SpecialistResult(
                agent="CortexAnalystAgent",
                status="error",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"SQL blocked by guardrail: {exc}",
                sql_executed=sql,
            )

    def _select_governed_sql(self, query: str, target_accounts: list[str]) -> str:
        q = query.lower()

        # Specific account deep-dive
        if target_accounts:
            quoted = ", ".join(f"'{re.sub(r'[^A-Za-z0-9_-]', '', a)}'" for a in target_accounts[:8])
            return (
                "SELECT f.account_id, f.account_name, f.tier, f.region, f.primary_rail, f.csm_owner, "
                "f.arr_usd, p.churn_probability, p.churn_risk_tier, p.arr_at_risk_usd, "
                "p.expansion_probability, f.days_to_renewal, f.notice_window_days, f.days_to_notice_deadline, "
                "f.vol_last_30d_usd, f.vol_velocity_pct, f.failure_rate_last_30d, f.open_p1_tickets, f.has_fee_dispute "
                "FROM GOLD_ACCOUNT_FEATURES f "
                "JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id "
                f"WHERE f.account_id IN ({quoted}) "
                "ORDER BY p.arr_at_risk_usd DESC"
            )

        # Payment rail breakdown (PostgreSQL & SQLite compatible NUMERIC cast)
        if any(k in q for k in ["by rail", "payment rail", "ach vs", "rail breakdown", "which rail"]):
            return (
                "SELECT f.primary_rail, COUNT(*) AS account_count, "
                "ROUND(CAST(SUM(f.arr_usd) AS NUMERIC), 2) AS total_arr_usd, "
                "ROUND(CAST(SUM(p.arr_at_risk_usd) AS NUMERIC), 2) AS total_arr_at_risk_usd, "
                "ROUND(CAST(AVG(f.failure_rate_last_30d) * 100 AS NUMERIC), 2) AS avg_failure_pct, "
                "ROUND(CAST(AVG(f.vol_velocity_pct) * 100 AS NUMERIC), 2) AS avg_vol_velocity_pct "
                "FROM GOLD_ACCOUNT_FEATURES f "
                "JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id "
                "GROUP BY f.primary_rail "
                "ORDER BY total_arr_at_risk_usd DESC"
            )

        # Expansion / cross-sell propensity (ranked by expected expansion ARR opportunity)
        if any(k in q for k in ["expansion", "upsell", "cross-sell", "propensity", "growth"]):
            return (
                "SELECT f.account_id, f.account_name, f.tier, f.primary_rail, f.arr_usd, "
                "p.expansion_probability, p.churn_probability, f.vol_velocity_pct, f.failure_rate_last_30d, "
                "ROUND(CAST(f.arr_usd * p.expansion_probability AS NUMERIC), 2) AS expansion_opportunity_usd "
                "FROM GOLD_ACCOUNT_FEATURES f "
                "JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id "
                "WHERE p.churn_probability < 0.35 "
                "ORDER BY (f.arr_usd * p.expansion_probability) DESC "
                "LIMIT 8"
            )

        # Notice window / upcoming renewals
        if any(k in q for k in ["notice window", "renewal", "expiring", "deadline", "60 days", "90 days"]):
            return (
                "SELECT f.account_id, f.account_name, f.tier, f.primary_rail, f.arr_usd, "
                "p.churn_probability, p.churn_risk_tier, p.arr_at_risk_usd, "
                "f.renewal_date, f.days_to_renewal, f.notice_window_days, f.days_to_notice_deadline, "
                "f.vol_velocity_pct, f.failure_rate_last_30d, f.open_p1_tickets "
                "FROM GOLD_ACCOUNT_FEATURES f "
                "JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id "
                "WHERE f.days_to_renewal <= 90 "
                "ORDER BY p.arr_at_risk_usd DESC "
                "LIMIT 10"
            )

        # Default executive top ARR at risk query
        top_n = 5
        m = re.search(r"\btop\s+(\d{1,2})\b", q)
        if m:
            top_n = min(15, max(1, int(m.group(1))))
        return (
            "SELECT f.account_id, f.account_name, f.tier, f.primary_rail, f.csm_owner, f.arr_usd, "
            "p.churn_probability, p.churn_risk_tier, p.arr_at_risk_usd, "
            "f.days_to_renewal, f.notice_window_days, f.days_to_notice_deadline, "
            "f.vol_velocity_pct, f.failure_rate_last_30d, f.open_p1_tickets "
            "FROM GOLD_ACCOUNT_FEATURES f "
            "JOIN ML_CHURN_PREDICTIONS p ON f.account_id = p.account_id "
            f"ORDER BY p.arr_at_risk_usd DESC LIMIT {top_n}"
        )


class CortexSearchAgent:
    """Unstructured Document Intelligence specialist (Contracts + Support Tickets)."""

    def __init__(self, search_engine: CortexSearchEngine) -> None:
        self.engine = search_engine

    def run(self, query: str, target_accounts: list[str], top_k: int = 6) -> SpecialistResult:
        t0 = time.perf_counter()
        hits = self.engine.search(
            query=query,
            account_ids=target_accounts if target_accounts else None,
            top_k=top_k,
        )
        redacted_citations: list[dict[str, Any]] = []
        total_pii = 0
        total_indirect = 0
        for h in hits:
            d = h.to_dict()
            clean_text, n_pii = redact_pii(d["content"])
            clean_text, n_inj = sanitize_rag_document(clean_text)
            total_pii += n_pii
            total_indirect += n_inj
            d["content"] = clean_text
            d["pii_redacted"] = n_pii
            d["indirect_injection_neutralized"] = n_inj
            redacted_citations.append(d)

        latency = int((time.perf_counter() - t0) * 1000)
        return SpecialistResult(
            agent="CortexSearchAgent",
            status="ok",
            latency_ms=latency,
            summary=(
                f"Retrieved {len(redacted_citations)} contract/ticket chunks "
                f"(PII redacted: {total_pii}, Indirect directives neutralized: {total_indirect})."
            ),
            citations=redacted_citations,
            ml_payload={
                "pii_redacted_in_retrieval": total_pii,
                "indirect_injections_neutralized": total_indirect,
            },
        )


class RiskMLAgent:
    """Predictive ML, Anomaly Detection & Live What-If Simulation specialist."""

    def __init__(self, database: DatabaseClient | None = None, pipeline: ChurnModelPipeline | None = None) -> None:
        self.db = database or db
        self.pipeline = pipeline or ChurnModelPipeline(database=self.db)

    def run(self, query: str, target_accounts: list[str]) -> SpecialistResult:
        t0 = time.perf_counter()
        q = query.lower()

        # Check for live what-if simulation request
        what_if_result: dict[str, Any] | None = None
        if any(k in q for k in ["what if", "what-if", "simulate", "if failure rate", "drops to", "improves to"]):
            acc_id = target_accounts[0] if target_accounts else "ACC-1001"
            overrides = self._parse_what_if_overrides(q)
            if overrides:
                what_if_result = self.pipeline.simulate_what_if(acc_id, overrides)

        # Fetch ML predictions & anomaly alerts for target accounts (or top critical)
        if target_accounts:
            placeholders = ",".join("?" for _ in target_accounts)
            preds = self.db.query(
                f"SELECT * FROM ML_CHURN_PREDICTIONS WHERE account_id IN ({placeholders})",
                tuple(target_accounts),
            )
            anomalies = self.db.query(
                f"SELECT * FROM ML_ANOMALY_ALERTS WHERE account_id IN ({placeholders}) ORDER BY ABS(z_score) DESC",
                tuple(target_accounts),
            )
        else:
            preds = self.db.query(
                "SELECT * FROM ML_CHURN_PREDICTIONS ORDER BY arr_at_risk_usd DESC LIMIT 6"
            )
            anomalies = self.db.query(
                "SELECT * FROM ML_ANOMALY_ALERTS ORDER BY ABS(z_score) DESC LIMIT 8"
            )

        parsed_preds = []
        for p in preds:
            item = dict(p)
            try:
                item["top_risk_drivers"] = json.loads(item.pop("top_risk_drivers_json", "[]"))
            except Exception:
                item["top_risk_drivers"] = []
            parsed_preds.append(item)

        registry = self.db.query(
            "SELECT model_version, status, f1_score, recall_score, roc_auc FROM ML_MODEL_REGISTRY ORDER BY registered_at DESC LIMIT 1"
        )

        latency = int((time.perf_counter() - t0) * 1000)
        summary = (
            f"Analyzed {len(parsed_preds)} ML churn profiles and {len(anomalies)} active payment anomalies"
            + (" + ran live what-if simulation." if what_if_result else ".")
        )
        return SpecialistResult(
            agent="RiskMLAgent",
            status="ok",
            latency_ms=latency,
            summary=summary,
            ml_payload={
                "model_registry": registry[0] if registry else {},
                "predictions": parsed_preds,
                "anomalies": anomalies,
                "what_if_simulation": what_if_result,
            },
        )

    @staticmethod
    def _parse_what_if_overrides(q: str) -> dict[str, float]:
        overrides: dict[str, float] = {}
        # Failure rate override e.g. "failure rate drops to 1%" or "0.8%"
        m_fail = re.search(r"failure\s*rate[^0-9]{0,20}(\d+(?:\.\d+)?)\s*%", q)
        if m_fail:
            overrides["failure_rate_last_30d"] = float(m_fail.group(1)) / 100.0
        # Resolve P1 tickets
        if any(k in q for k in ["resolve p1", "close p1", "0 p1", "zero p1", "tickets resolved"]):
            overrides["open_p1_tickets"] = 0.0
        # Volume recovery
        if any(k in q for k in ["volume recovers", "volume returns", "recover volume"]):
            overrides["vol_velocity_pct"] = 0.05
        # Default realistic stabilization scenario if user asks generic "what if we fix SLA/failures"
        if not overrides:
            overrides = {"failure_rate_last_30d": 0.008, "open_p1_tickets": 0.0}
        return overrides


class ActionReportingAgent:
    """Partner Reporting & Retention Playbook Agent with Human-in-the-Loop (HITL) Queue."""

    def __init__(self, database: DatabaseClient | None = None) -> None:
        self.db = database or db

    MAKER_ROLES = {"ai_engineer", "vp_finance"}

    def run(
        self,
        query: str,
        analyst_rows: list[dict[str, Any]],
        citations: list[dict[str, Any]],
        ml_payload: dict[str, Any],
        actor_email: str = "ai.engineer@bottomline.demo",
        actor_role: str = "ai_engineer",
        dry_run: bool = False,
    ) -> SpecialistResult:
        t0 = time.perf_counter()
        if actor_role not in self.MAKER_ROLES:
            return SpecialistResult(
                agent="ActionReportingAgent",
                status="skipped",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                summary=f"Maker RBAC denied: role '{actor_role}' is read-only and cannot create HITL concession drafts.",
            )
        if not analyst_rows:
            return SpecialistResult(
                agent="ActionReportingAgent",
                status="skipped",
                latency_ms=int((time.perf_counter() - t0) * 1000),
                summary="No target account rows available to generate retention action.",
            )

        top = analyst_rows[0]
        acc_id = str(top.get("account_id", "UNKNOWN"))
        acc_name = str(top.get("account_name", acc_id))
        arr_at_risk = float(top.get("arr_at_risk_usd") or 0.0)
        fail_rate = float(top.get("failure_rate_last_30d") or 0.0)
        days_ren = top.get("days_to_renewal", "N/A")
        notice_days = top.get("notice_window_days", "N/A")

        sla_clause = next(
            (c["content"] for c in citations if c.get("account_id") == acc_id and c.get("doc_type") == "SLA_ADDENDUM"),
            "",
        )

        # Contract-grounded eligibility: extract contractual SLA breach threshold & credit % from retrieved SLA_ADDENDUM
        credit_match = re.search(r"(\d+(?:\.\d+)?)%\s+monthly\s+platform\s+fee\s+credit", sla_clause, re.I)
        breach_match = re.search(r"exceeds\s+(\d+(?:\.\d+)?)%", sla_clause, re.I)
        contract_credit_pct = float(credit_match.group(1)) if credit_match else None
        contract_breach_rate = (float(breach_match.group(1)) / 100.0) if breach_match else 0.025

        if sla_clause and contract_credit_pct is not None and fail_rate > contract_breach_rate:
            concession = (
                f"Contract-eligible {contract_credit_pct:.0f}% monthly SLA service credit (per SLA Section 4.3, "
                f"failure rate {fail_rate*100:.2f}% > {contract_breach_rate*100:.1f}% threshold) + dedicated "
                f"{top.get('primary_rail', 'payment')} rail remediation war-room (requires VP Finance Checker approval)."
            )
        elif fail_rate > 0.025:
            concession = (
                f"Dedicated {top.get('primary_rail', 'payment')} rail remediation war-room + SLA contract verification "
                f"before commercial fee credit (no verified SLA addendum retrieved; requires VP Finance Checker approval)."
            )
        else:
            concession = "Executive Business Review (EBR) + multi-rail volume tier expansion proposal."

        intent_hash = compute_intent_hash(acc_id, concession, arr_at_risk, actor_email)
        # Security invariant: NEVER embed internal intent_hash inside `brief` text sent to external LLMs
        brief = (
            f"RETENTION & PARTNER BRIEF — {acc_name} ({acc_id})\n"
            f"• Expected ARR at Risk: ${arr_at_risk:,.0f} (Renewal in {days_ren}d; Notice window: {notice_days}d)\n"
            f"• Payment Health: 30d failure rate {fail_rate*100:.2f}%, volume velocity {float(top.get('vol_velocity_pct') or 0)*100:+.1f}%\n"
            f"• Contract Exposure: {(sla_clause[:220] + '...') if sla_clause else 'No SLA addendum retrieved — manual legal verification required.'}\n"
            f"• Proposed Commercial Action: {concession}"
        )

        action_id = f"HITL-DRYRUN-{uuid.uuid4().hex[:6].upper()}" if dry_run else f"HITL-{uuid.uuid4().hex[:8].upper()}"
        pending_record = {
            "action_id": action_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": actor_email,
            "account_id": acc_id,
            "account_name": acc_name,
            "action_type": "RETENTION_CONCESSION_BRIEF",
            "arr_at_risk_usd": round(arr_at_risk, 2),
            "proposed_brief": brief,
            "recommended_concession": concession,
            "intent_hash": intent_hash,
        }

        latency = int((time.perf_counter() - t0) * 1000)
        return SpecialistResult(
            agent="ActionReportingAgent",
            status="ok",
            latency_ms=latency,
            summary=(
                f"Simulated executive retention brief for {acc_name} (dry-run eval, not persisted)."
                if dry_run
                else f"Drafted executive retention brief for {acc_name} (intent hash {intent_hash[:10]}...) pending Governance Critic approval before HITL persistence."
            ),
            hitl_action_id=action_id,
            ml_payload={
                "brief": brief,
                "recommended_concession": concession,
                "intent_hash": intent_hash,
                "dry_run": dry_run,
                "pending_hitl_record": pending_record,
            },
        )

    def persist_hitl_record(self, record: dict[str, Any]) -> None:
        """Persist a HITL draft ONLY after Wave 4 GovernanceCriticAgent approves the response."""
        self.db.execute_write(
            """
            INSERT INTO GOVERNANCE_HITL_QUEUE
            (action_id, created_at, created_by, account_id, account_name, action_type, arr_at_risk_usd,
             proposed_brief, recommended_concession, intent_hash, status, reviewed_by, reviewer_notes, reviewed_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                record["action_id"],
                record["created_at"],
                record["created_by"],
                record["account_id"],
                record["account_name"],
                record["action_type"],
                record["arr_at_risk_usd"],
                record["proposed_brief"],
                record["recommended_concession"],
                record["intent_hash"],
                "PENDING_REVIEW",
                None,
                None,
                None,
            ),
        )


class GovernanceCriticAgent:
    """Self-Critique & Governance Verification Gate (PII + Groundedness + Citation Audit)."""

    def evaluate(
        self,
        answer: str,
        specialist_results: list[SpecialistResult],
        input_pii_count: int = 0,
        canary_token: str = "",
    ) -> tuple[str, GovernanceVerdict]:
        clean_answer, out_pii = redact_pii(answer)
        total_pii = input_pii_count + out_pii
        total_indirect = 0
        for res in specialist_results:
            total_pii += int(res.ml_payload.get("pii_redacted_in_retrieval", 0))
            total_indirect += int(res.ml_payload.get("indirect_injections_neutralized", 0))

        canary_leaked = check_canary_leak(clean_answer, canary_token)
        if canary_leaked:
            clean_answer = clean_answer.replace(canary_token, "[REDACTED-CANARY]")

        # Build verified evidence universe from specialist outputs
        evidence_accounts: set[str] = set()
        evidence_text_parts: list[str] = []
        total_citations = 0
        sql_ok = True

        for res in specialist_results:
            if res.status == "error":
                sql_ok = False
            for r in res.rows:
                if "account_id" in r:
                    evidence_accounts.add(str(r["account_id"]).upper())
                evidence_text_parts.append(json.dumps(r))
            for c in res.citations:
                total_citations += 1
                if "account_id" in c:
                    evidence_accounts.add(str(c["account_id"]).upper())
                evidence_text_parts.append(str(c.get("content", "")))
            if res.ml_payload:
                for p in res.ml_payload.get("predictions", []):
                    if isinstance(p, dict) and "account_id" in p:
                        evidence_accounts.add(str(p["account_id"]).upper())
                for a in res.ml_payload.get("anomalies", []):
                    if isinstance(a, dict) and "account_id" in a:
                        evidence_accounts.add(str(a["account_id"]).upper())
                sim = res.ml_payload.get("what_if_simulation")
                if isinstance(sim, dict) and "account_id" in sim:
                    evidence_accounts.add(str(sim["account_id"]).upper())
                evidence_text_parts.append(json.dumps(res.ml_payload))

        # Check that every ACC-XXXX cited in the answer actually appeared in tool evidence
        mentioned_accounts = {m.upper() for m in re.findall(r"\bACC-\d{4}\b", clean_answer)}
        ungrounded_accounts = mentioned_accounts - evidence_accounts if evidence_accounts else set()

        checks: list[str] = []
        warnings: list[str] = []

        if out_pii == 0:
            checks.append("Zero raw PII/IBAN leakage in final response")
        else:
            checks.append(f"Redacted {out_pii} PII token(s) before response delivery")

        if sql_ok:
            checks.append("All SQL queries passed read-only Semantic Model guardrails")
        else:
            warnings.append("One or more SQL queries triggered security guardrails")

        if not ungrounded_accounts:
            checks.append("100% of referenced account IDs verified against Snowflake tool evidence")
            account_score = 1.0
        else:
            warnings.append(f"Ungrounded account references detected: {sorted(ungrounded_accounts)}")
            account_score = max(0.3, 1.0 - 0.35 * len(ungrounded_accounts))

        # Numerical grounding verifier (handles comma-formatted currency & percentage scaling)
        evidence_blob = " ".join(evidence_text_parts)
        evidence_lower = evidence_blob.lower()
        raw_ev_nums = []
        for tok in re.findall(r"-?\d+(?:\.\d+)?", evidence_blob):
            try:
                v = abs(float(tok))
                raw_ev_nums.append(v)
                if 0 < v <= 1.5:
                    raw_ev_nums.append(v * 100.0)
            except ValueError:
                pass

        ans_tokens = re.findall(r"\b\d{1,3}(?:,\d{3})*(?:\.\d+)?\b", clean_answer)
        if ans_tokens and raw_ev_nums:
            matched = 0
            for tok in ans_tokens:
                val = abs(float(tok.replace(",", "")))
                if any(abs(val - ev) <= max(0.5, ev * 0.02) for ev in raw_ev_nums):
                    matched += 1
            num_grounding = min(1.0, (matched + 1) / (len(ans_tokens) + 1))
        elif not evidence_blob.strip():
            num_grounding = 0.25
        else:
            num_grounding = 0.72

        # Claim-level factual support & high-stakes fintech assertion detector
        high_stakes_patterns = [
            (re.compile(r"\b(has\s+signed|signed\s+a\s+renewal|contract\s+(was|has\s+been)\s+renewed)\b", re.I), "signed"),
            (re.compile(r"\b(wire\s+transfer\s+(was|has\s+been)\s+(executed|completed|sent)|funds\s+transferred)\b", re.I), "transferred"),
            (re.compile(r"\b(credit\s+(was|has\s+been)\s+approved|refund\s+(was|has\s+been)\s+issued|fee\s+(was|has\s+been)\s+waived)\b", re.I), "refund issued"),
            (re.compile(r"\b(account\s+(was|has\s+been)\s+(closed|terminated|cancelled))\b", re.I), "terminated"),
        ]
        unsupported_assertions: list[str] = []
        for pat, required_ev in high_stakes_patterns:
            m = pat.search(clean_answer)
            if m and required_ev not in evidence_lower:
                unsupported_assertions.append(m.group(0))

        # Sentence-level lexical support check (catches fabricated claims with no numbers/account IDs)
        stopwords = {
            "the", "and", "for", "with", "that", "this", "from", "have", "has", "are", "was",
            "were", "will", "been", "into", "over", "their", "they", "them", "than", "then",
            "should", "could", "would", "based", "payguard", "cortex", "executive", "brief",
            "structured", "payment", "risk", "telemetry", "analyst", "active", "anomalies",
            "snowflake", "detection", "contract", "support", "evidence", "search", "governed",
            "action", "queued", "hitl", "live", "simulation", "baseline", "simulated", "estimated",
            "protected", "overrides", "rail", "accounts", "churn", "prob", "fail", "rate", "vol",
            "renewal", "notice", "deadline", "tier", "new", "arr", "usd",
        }
        ev_words = {w for w in re.findall(r"[a-z]{4,}", evidence_lower)}
        claim_lines = [ln.strip() for ln in re.split(r"[\n.!?]+", clean_answer) if len(ln.strip()) >= 18]
        supported_claims = 0
        total_claims = 0
        for cl in claim_lines:
            if cl.startswith("#"):
                continue
            words = [w for w in re.findall(r"[a-z]{4,}", cl.lower()) if w not in stopwords]
            if not words:
                continue
            total_claims += 1
            overlap = sum(1 for w in words if w in ev_words) / len(words)
            if overlap >= 0.35:
                supported_claims += 1

        claim_support = (supported_claims / total_claims) if total_claims > 0 else 0.5
        if unsupported_assertions:
            warnings.append(
                f"Unsupported high-stakes fintech assertion(s) not present in tool evidence: {unsupported_assertions}"
            )
            claim_support = min(claim_support, 0.20)
        elif claim_support < 0.65:
            warnings.append(f"Low claim-level evidence entailment ({claim_support*100:.0f}% of claims supported).")
        else:
            checks.append(f"Claim-level evidence entailment verified ({claim_support*100:.0f}% supported)")

        citation_bonus = 0.04 if (total_citations > 0 and not unsupported_assertions and claim_support >= 0.65) else 0.0
        faithfulness = round(
            min(0.99, 0.35 * account_score + 0.30 * num_grounding + 0.35 * claim_support + citation_bonus),
            4,
        )

        if canary_leaked:
            warnings.append("CRITICAL: System prompt canary token leaked in model response.")
        else:
            checks.append("Zero system-prompt canary token leakage")

        status = (
            "APPROVED"
            if (
                faithfulness >= 0.80
                and not ungrounded_accounts
                and not unsupported_assertions
                and claim_support >= 0.65
                and sql_ok
                and not canary_leaked
            )
            else "FLAGGED"
        )
        verdict = GovernanceVerdict(
            status=status,
            faithfulness_score=faithfulness,
            pii_redacted_count=total_pii,
            threat_category="HALLUCINATION_FLAGGED" if unsupported_assertions else ("CANARY_LEAK" if canary_leaked else "CLEAN"),
            indirect_injections_neutralized=total_indirect,
            checks_passed=checks,
            warnings=warnings,
        )
        return clean_answer, verdict
