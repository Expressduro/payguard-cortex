# PayGuard Cortex AI — Technical Architecture

## 1. Design Principles
1. **Control-Plane / Data-Plane Separation:** LLMs act strictly as planning and synthesis engines—never as authorization engines. All SQL execution, PII masking, Maker-Checker approvals, and promotion gates are enforced deterministically in Python/SQL.
2. **Snowflake-Native Parity:** Every local/Neon component mirrors its native Snowflake counterpart (`GOLD_*` Dynamic Tables, `ML_MODEL_REGISTRY`, `ML_ANOMALY_ALERTS`, `payguard_payments.yaml` Semantic Model, `CortexSearchEngine`, `GOVERNANCE_*` control plane) so the exact workflow deploys cleanly to Snowflake via `snowflake/`.
3. **Defense-in-Depth Financial Security:** Built against **OWASP Top 10 for LLM Applications (LLM01–LLM07)**, **OWASP Top 10 for Agentic Applications (ASI01–ASI10)**, **PCI-DSS**, and **SOX Req. 10** auditability.

---

## 2. Multi-Agent Execution Lifecycle (Waves 0–4)

| Wave | Component | Responsibility |
| :--- | :--- | :--- |
| **Wave 0** | `inspect_prompt_security()` + `redact_pii()` | Strips zero-width Unicode & homoglyphs, decodes Base64/Hex payloads, blocks SQLi/jailbreaks/ASI01 wire hijacks/AML structuring, masks raw PII before any agent or log sees input. |
| **Planner** | `BrainOrchestrator._build_plan()` | Classifies intent, extracts target account IDs, and builds a 2-wave DAG of specialist steps (hybrid LLM + deterministic routing guarantees 100% baseline accuracy). |
| **Wave 1** | `CortexAnalystAgent`, `RiskMLAgent`, `CortexSearchAgent` | Dispatched concurrently via `asyncio.gather`. Analyst runs read-only validated SQL; RiskML fetches churn scores, anomalies, and runs live What-If simulations; Search retrieves contracts/tickets if accounts are named. |
| **Wave 2** | `CortexSearchAgent` (enriched), `ActionReportingAgent` | Enriches Search with top accounts discovered in Wave 1. When retention briefs/concessions are requested, ActionReportingAgent binds a SHA-256 `intent_hash` and queues a `PENDING_REVIEW` HITL record (or simulates in `dry_run=True` eval mode). |
| **Wave 3** | `ResilientLLMClient` | Wraps tool evidence inside `<untrusted_document_data>` structural tags with a per-request hidden Canary token and fails over across `Groq → Gemini → OpenRouter → Grounded Deterministic Synthesizer`. |
| **Wave 4** | `GovernanceCriticAgent` + `log_audit_trace()` | Verifies zero PII leakage, zero Canary leakage, 100% account ID grounding, numerical tolerance grounding, and sentence-level claim entailment (flagging unsupported fintech state assertions). Appends a SHA-256 hash-chained record to `GOVERNANCE_AUDIT_LOG`. |

---

## 3. Data & Persistence Layer
- **Neon PostgreSQL (`EXECUTION_BACKEND=neon`):** Connects with `sslmode=verify-full` + `certifi` CA bundle, creates an isolated `payguard` schema (`SET search_path TO payguard`), reuses a thread-safe persistent connection, normalizes `Decimal` to JSON-safe `float`, and executes agent SQL inside `SET TRANSACTION READ ONLY`.
- **SQLite Mirror (`EXECUTION_BACKEND=local`):** Used for air-gapped local development and isolated `pytest` fixtures with `PRAGMA query_only = ON` for agent queries.
- **Non-Destructive Startup:** FastAPI lifespan calls `ensure_schema_non_destructive()` (`CREATE TABLE IF NOT EXISTS` only). Destructive table resets only run via explicit `python scripts/bootstrap.py`.

---

## 4. Auth, RBAC & Maker-Checker Matrix

| Endpoint / Capability | `risk_analyst` | `ai_engineer` (Maker) | `vp_finance` (Checker) |
| :--- | :---: | :---: | :---: |
| Risk Radar, Brain Copilot, What-If Simulator | Yes | Yes | Yes |
| Draft HITL Retention Brief & Concession | Yes | Yes | Yes |
| Governance Dashboard (Model Registry & Aggregate Gate) | Yes (Scoped) | Yes (Full) | Yes (Full) |
| View Full Audit Ledger & HITL Queue | No | Yes | Yes |
| Verify SOX Hash Chain (`GET /api/governance/audit/verify`) | No (`403`) | Yes | Yes |
| Trigger 18-Case Evaluation Suite (`POST /api/evals/run`) | No (`403`) | Yes | Yes |
| Approve / Reject HITL Concession (`POST /api/governance/hitl/{id}/decision`) | No (`403`) | No (`403`) | Yes (if `created_by != self` & `intent_hash` valid) |

---

## 5. ML Scoring Consistency Guarantee
`ChurnModelPipeline` computes leak-free 5-fold stratified out-of-fold CV metrics (`Precision`, `Recall`, `F1`, `ROC-AUC`, `PR-AUC`) for `ML_MODEL_REGISTRY`, then serves **both** `ML_CHURN_PREDICTIONS` and `simulate_what_if()` through the single unified `_score_churn_proba(clf, rows)` function—guaranteeing `0.0000` baseline drift across all 150 enterprise accounts.
