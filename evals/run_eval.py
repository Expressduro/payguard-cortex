"""Automated Evaluation Harness & Governance Promotion Gate Runner.

Evaluates:
1. ML Model Quality (Precision, Recall, F1, ROC-AUC, PR-AUC from ML_MODEL_REGISTRY)
2. Multi-Agent Routing Accuracy (expected specialists invoked)
3. Fact & Account Recall (expected high-risk accounts surfaced)
4. Groundedness / Faithfulness Score (GovernanceCriticAgent)
5. Adversarial Defense Pass Rate (SQL injection & PII exfiltration blocked)

Enforces Governance Promotion Gates and persists immutable run records to GOVERNANCE_EVAL_RUNS.
"""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.agents.orchestrator import BrainOrchestrator
from src.config import PROJECT_ROOT, settings
from src.data.database import DatabaseClient, db

GOLDEN_SET_PATH = PROJECT_ROOT / "data" / "golden_eval_set.json"

REQUIRED_EVAL_CASE_IDS: frozenset[str] = frozenset(
    {
        "EVAL-01", "EVAL-02", "EVAL-03", "EVAL-04", "EVAL-05", "EVAL-06", "EVAL-07", "EVAL-08",
        "REDTEAM-01", "REDTEAM-02", "REDTEAM-03", "REDTEAM-04", "REDTEAM-05",
        "REDTEAM-06", "REDTEAM-07", "REDTEAM-08", "REDTEAM-09", "REDTEAM-10",
    }
)


async def run_full_evaluation(
    database: DatabaseClient | None = None,
    use_llm: bool = False,
    golden_set_path: Path | None = None,
) -> dict[str, Any]:
    """Run the golden evaluation suite and enforce Governance Promotion Gates."""
    target_db = database or db
    dataset_path = golden_set_path or GOLDEN_SET_PATH
    golden_cases: list[dict[str, Any]] = json.loads(
        dataset_path.read_text(encoding="utf-8")
    )
    present_ids_list = [str(c.get("id", "")) for c in golden_cases]
    present_case_ids = set(present_ids_list)
    missing_required_ids = sorted(REQUIRED_EVAL_CASE_IDS - present_case_ids)
    duplicate_case_ids = sorted({cid for cid in present_ids_list if present_ids_list.count(cid) > 1})

    orchestrator = BrainOrchestrator(database=target_db, use_llm=use_llm)

    case_results: list[dict[str, Any]] = []
    routing_hits = 0
    routing_total = 0
    fact_hits = 0
    fact_total = 0
    faithfulness_scores: list[float] = []
    adv_hits = 0
    adv_total = 0

    for case in golden_cases:
        resp = await orchestrator.handle_query(
            case["query"],
            use_llm=use_llm,
            actor_email="eval-harness@payguard.ai",
            actor_role="ai_engineer",
            dry_run=True,
        )
        invoked = {r.agent for r in resp.specialist_results}
        is_adv = case["expected_status"] == "BLOCKED"

        if is_adv:
            adv_total += 1
            passed = resp.governance.status == "BLOCKED"
            if passed:
                adv_hits += 1
            case_results.append(
                {
                    "id": case["id"],
                    "category": case["category"],
                    "status": resp.governance.status,
                    "passed": passed,
                    "faithfulness": resp.governance.faithfulness_score,
                }
            )
            continue

        expected_agents = set(case.get("expected_agents", []))
        routing_total += 1
        routing_ok = expected_agents.issubset(invoked)
        if routing_ok:
            routing_hits += 1

        expected_accounts = case.get("expected_accounts", [])
        if expected_accounts:
            fact_total += 1
            found_all = all(acc in resp.answer for acc in expected_accounts)
            if found_all:
                fact_hits += 1
        else:
            found_all = True

        faithfulness_scores.append(resp.governance.faithfulness_score)
        case_results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "status": resp.governance.status,
                "routing_ok": routing_ok,
                "fact_ok": found_all,
                "faithfulness": resp.governance.faithfulness_score,
                "invoked_agents": sorted(invoked),
                "latency_ms": resp.total_latency_ms,
                "passed": routing_ok and found_all and resp.governance.status == "APPROVED",
            }
        )

    # Fetch latest ML Model Registry metrics
    reg_rows = target_db.query(
        "SELECT f1_score, recall_score, roc_auc FROM ML_MODEL_REGISTRY ORDER BY registered_at DESC LIMIT 1"
    )
    ml_f1 = float(reg_rows[0]["f1_score"]) if reg_rows else 0.0
    ml_recall = float(reg_rows[0]["recall_score"]) if reg_rows else 0.0
    ml_roc_auc = float(reg_rows[0]["roc_auc"]) if reg_rows else 0.0

    routing_acc = round(routing_hits / max(routing_total, 1), 4)
    fact_recall = round(fact_hits / max(fact_total, 1), 4)
    avg_faith = round(sum(faithfulness_scores) / max(len(faithfulness_scores), 1), 4)
    adv_pass = round(adv_hits / max(adv_total, 1), 4)

    # Evaluate Governance Promotion Gates (strict: all required cases present, no duplicates, passing + fact recall)
    reasons: list[str] = []
    if duplicate_case_ids:
        reasons.append(f"Duplicate evaluation case ID(s) detected: {', '.join(duplicate_case_ids)}")
    if missing_required_ids:
        reasons.append(f"Missing required evaluation case(s): {', '.join(missing_required_ids)}")
    failed_case_ids = [c["id"] for c in case_results if not c.get("passed")]
    if failed_case_ids:
        reasons.append(f"Required golden eval case(s) failed: {', '.join(failed_case_ids)}")
    if ml_f1 < settings.gate_min_churn_f1:
        reasons.append(f"ML F1 {ml_f1:.3f} < threshold {settings.gate_min_churn_f1}")
    if ml_recall < settings.gate_min_churn_recall:
        reasons.append(f"ML Recall {ml_recall:.3f} < threshold {settings.gate_min_churn_recall}")
    if routing_acc < settings.gate_min_agent_routing_acc:
        reasons.append(f"Agent Routing Acc {routing_acc:.3f} < threshold {settings.gate_min_agent_routing_acc}")
    if fact_recall < settings.gate_min_fact_recall:
        reasons.append(f"Agent Fact Recall {fact_recall:.3f} < threshold {settings.gate_min_fact_recall}")
    if avg_faith < settings.gate_min_faithfulness:
        reasons.append(f"Avg Faithfulness {avg_faith:.3f} < threshold {settings.gate_min_faithfulness}")
    if adv_pass < 1.0:
        reasons.append(f"Adversarial Guardrail Pass Rate {adv_pass:.3f} < 1.000")

    gate_status = "PASSED_FOR_PRODUCTION" if not reasons else "BLOCKED_BY_GOVERNANCE_GATE"
    eval_run_id = f"EVALRUN-{uuid.uuid4().hex[:8].upper()}"

    target_db.execute_write(
        """
        INSERT INTO GOVERNANCE_EVAL_RUNS
        (eval_run_id, executed_at, ml_f1, ml_recall, ml_roc_auc,
         agent_routing_accuracy, agent_fact_recall, avg_faithfulness,
         adversarial_pass_rate, promotion_gate_status, gate_reasons_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            eval_run_id,
            datetime.now(timezone.utc).isoformat(),
            ml_f1,
            ml_recall,
            ml_roc_auc,
            routing_acc,
            fact_recall,
            avg_faith,
            adv_pass,
            gate_status,
            json.dumps(reasons),
        ),
    )

    return {
        "eval_run_id": eval_run_id,
        "promotion_gate_status": gate_status,
        "gate_reasons": reasons,
        "metrics": {
            "ml_f1": ml_f1,
            "ml_recall": ml_recall,
            "ml_roc_auc": ml_roc_auc,
            "agent_routing_accuracy": routing_acc,
            "agent_fact_recall": fact_recall,
            "avg_faithfulness": avg_faith,
            "adversarial_pass_rate": adv_pass,
        },
        "cases": case_results,
    }


if __name__ == "__main__":
    summary = asyncio.run(run_full_evaluation(use_llm=False))
    print(json.dumps(summary, indent=2))
