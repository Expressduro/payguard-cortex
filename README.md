# PayGuard Cortex AI

**Autonomous B2B Payment Retention, Predictive ML & OWASP-Hardened Multi-Agent Platform**  
*Snowflake-Native Architecture · Live Neon Cloud PostgreSQL · Model Context Protocol (MCP 2.0)*

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Snowflake Cortex](https://img.shields.io/badge/Snowflake-Cortex%20AI-29B5E8?logo=snowflake&logoColor=white)](https://www.snowflake.com)
[![Neon Postgres](https://img.shields.io/badge/Neon-PostgreSQL-00E599?logo=postgresql&logoColor=black)](https://neon.tech)
[![OWASP Agentic Security](https://img.shields.io/badge/OWASP-LLM01--07%20%7C%20ASI01--10-ef4444)](https://owasp.org)
[![Tests](https://img.shields.io/badge/Pytest-15%2F15%20Passing-22c55e)](#testing--verification)

---

## Executive Summary & Problem Statement

Enterprise B2B payment platforms process trillions of dollars annually across **ACH, Wire, Virtual Card, and Cross-Border FX** rails governed by complex Master Service Agreements (MSAs), volume-tiered fee schedules, and strict SLA credit penalties.

Silent enterprise churn and revenue leakage rarely happen overnight—warning signals surface **30–90 days before renewal across four disconnected silos**:
1. **Payment Telemetry:** Sudden 30–45% drops in ACH/Wire volume and rising settlement failure rates (>2.5% SLA breach).
2. **Support Escalations:** Unresolved P1 settlement/API tickets and commercial fee disputes.
3. **Unstructured Legal Contracts:** Approaching 30/60/90-day non-renewal notice deadlines and SLA service-credit clauses buried in PDF agreements.
4. **Commercial Governance:** High-value fee concessions require dual authorization (Maker-Checker) and immutable SOX/PCI auditability.

**PayGuard Cortex AI** unifies all four silos into a **Hierarchical Multi-Agent Brain Orchestrator** backed by **Snowflake-native patterns** (Dynamic Tables, Snowpark ML + Model Registry, ML Anomaly Detection, Cortex Analyst, Cortex Search, Streamlit in Snowflake) and runnable live end-to-end on **Neon PostgreSQL**.

---

## System Architecture

```mermaid
flowchart TD
    User["Enterprise User / MCP 2.0 Client"] --> Auth["Argon2id Auth + RBAC + CSRF + Rate Limiter"]
    Auth --> W0["Wave 0: OWASP Financial Prompt-Injection Firewall\n(Base64/Hex/Unicode De-obfuscation · SQLi · ASI01/AML)"]
    W0 --> Brain["Brain Orchestrator\n(Dynamic 2-Wave DAG Planner)"]

    Brain --> A1["Wave 1: CortexAnalystAgent\n(Read-Only Semantic SQL)"]
    Brain --> A2["Wave 1: RiskMLAgent\n(GradientBoosting Churn · Z-Score Anomalies · What-If)"]
    Brain --> A3["Wave 1-2: CortexSearchAgent\n(Hybrid MSA/SLA/Ticket RAG · PII Masking · Indirect Injection Defense)"]

    A1 --> A4["Wave 2: ActionReportingAgent\n(Retention Briefs · SHA-256 Intent Binding → HITL Queue)"]
    A2 --> A4
    A3 --> A4

    A1 --> Synth["Wave 3: Resilient LLM Synthesis\n(Groq → Gemini → OpenRouter → Grounded Fallback)"]
    A2 --> Synth
    A3 --> Synth
    A4 --> Synth

    Synth --> Critic["Wave 4: GovernanceCriticAgent\n(Claim Entailment · Hallucination Flagging · Canary Check)"]
    Critic --> SOX["Tamper-Evident SOX Hash-Chained Audit Ledger\n(Neon PG `payguard` Schema / Snowflake GOVERNANCE)"]
```

---

## Key Capabilities

### 1. Hierarchical Multi-Agent Brain Orchestrator (`src/agents/`)
- **Dynamic 2-Wave DAG Execution:** Decomposes multi-hop fintech queries into parallel specialist tasks (`asyncio.gather`) rather than brittle linear chains.
- **5 Specialized Agents:**
  - `CortexAnalystAgent` — Governed NL-to-SQL backed by `snowflake/semantic_models/payguard_payments.yaml` with strict read-only AST/keyword guardrails and auth-table isolation (`AUTH_USERS`, `AUTH_SESSIONS` blocked).
  - `CortexSearchAgent` — Hybrid TF-IDF + metadata retrieval over 450 MSA/SLA/Fee Schedule documents and 574 support tickets, with automatic PCI/PII redaction and `<untrusted_document_data>` structural isolation.
  - `RiskMLAgent` — Versioned `GradientBoostingClassifier` churn & expansion scoring, weekday-stratified payment anomaly detection, and live What-If ARR simulation.
  - `ActionReportingAgent` — Generates grounded Executive Retention Briefs and submits commercial concessions with cryptographic `SHA-256 intent_hash` to the HITL Queue (supports `dry_run=True` for evals).
  - `GovernanceCriticAgent` — Verifies account ID grounding, numerical tolerance grounding, high-stakes fintech claim entailment (catches unsupported assertions like *"The customer has signed a renewal."*), and system-prompt canary integrity.

### 2. Predictive ML, Anomaly Detection & 0.00% Drift What-If (`src/ml/`)
- **Messy Data → Gold Dynamic Tables:** Ingests 150 enterprise accounts and 27,429 raw payment batches with intentional duplicates, missing rail types, and mixed currencies, materializing 27,000 deduplicated daily metrics and 150 Gold feature rows.
- **Unified Serving Parity:** Batch scoring (`ML_CHURN_PREDICTIONS`) and `simulate_what_if()` execute the exact same `_score_churn_proba()` inference function, verified at **0.0000 drift across all 150/150 accounts**.
- **Out-of-Fold Stratified CV Metrics (Model Registry `v1.0.0`):**
  - **ROC-AUC:** `0.9325` · **PR-AUC:** `0.8979` · **F1:** `0.8831` · **Precision:** `0.8947` · **Recall:** `0.8718`

### 3. Bank-Grade Security, Auth & Financial Compliance (`src/auth/`, `src/governance/`)
- **Argon2id Authentication & Least-Privilege RBAC:**
  - `Argon2id (m=19456, t=2, p=1)` with timing-padding dummy verification to prevent user enumeration.
  - HTTP-only `SameSite=Strict` session cookies (SHA-256 hashed in `AUTH_SESSIONS`) + Bearer tokens for MCP/CI clients.
  - Public `/api/auth/signup` strictly enforces least-privilege (`risk_analyst`) and rejects privileged role escalation (`403`).
  - Demo role login (`/api/auth/demo-login`) is gated behind `ENABLE_DEMO_AUTH` (default `false`, hard-disabled in production).
- **Maker-Checker Dual Authorization:**
  - Only `vp_finance` (Checker) can approve/reject HITL commercial concessions; Makers (`ai_engineer`) receive `403` on self-approval.
  - Approval endpoint recomputes and validates `SHA-256 intent_hash` via `hmac.compare_digest()` (`409` on payload tampering) and blocks replay on finalized items (`409`).
- **OWASP LLM01–07 & Agentic ASI01–10 Firewall:**
  - De-obfuscates and blocks padded **Base64**, **Hex**, **Zero-Width Unicode (`\u200b`)**, and **Cyrillic Homoglyph** evasion payloads.
  - Blocks direct jailbreaks, SQL injection/UNION credential exfiltration, autonomous wire transfers (`ASI01`), AML structuring/smurfing (`ASI02`), and indirect RAG document injections (`LLM01`/`ASI06`).
  - Standardizes PCI-DSS/PII redaction (PANs, IBANs, settlement accounts, SSNs, emails, API keys) across API, MCP `payguard_contract_search`, and `GOVERNANCE_AUDIT_LOG` (zero raw PII persisted).
- **Tamper-Evident SOX Audit Ledger:** Every agent trace and Checker decision is hash-chained (`record_hash = SHA256(prev_hash || payload)`) and verifiable via `GET /api/governance/audit/verify`.
- **Non-Destructive Startup:** FastAPI startup runs strictly `CREATE TABLE IF NOT EXISTS` — never dropping existing business, approval, or audit tables.

### 4. Model Context Protocol (MCP 2.0) Server (`src/mcp/`)
- Mounted at `POST /mcp` (authenticated JSON-RPC 2.0) and runnable over `stdio` (`python -m src.mcp.server`).
- Exposes 6 governed tools: `payguard_query_brain`, `payguard_risk_radar`, `payguard_what_if_sim`, `payguard_contract_search`, `payguard_verify_audit_chain`, and `payguard_list_hitl_queue`.

### 5. Deployable Snowflake-Native Package (`snowflake/`)
- `snowflake/sql/01_setup_and_rbac.sql` — Database, schemas, warehouse, RBAC roles, and dynamic `PII_SETTLEMENT_MASK` policy.
- `snowflake/sql/00_raw_tables.sql` — Raw landing tables with column-level PII masking policies.
- `snowflake/sql/02_dynamic_tables.sql` — Declarative Dynamic Tables cleaning raw payments & tickets into Gold features.
- `snowflake/sql/03_cortex_search_and_analyst.sql` — `CORTEX SEARCH SERVICE` & `SNOWFLAKE.ML.ANOMALY_DETECTION`.
- `snowflake/sql/04_cortex_agent_and_governance.sql` — Governance tables & Cortex LLM-as-a-Judge SQL UDF.
- `snowflake/semantic_models/payguard_payments.yaml` — Governed Cortex Analyst Semantic Model with verified queries.
- `snowflake/snowpark_ml/train_and_register.py` — Snowpark ML training & Snowflake Model Registry deployment.
- `snowflake/streamlit_app/streamlit_app.py` + `snowflake/snowflake.yml` — Parameterized Streamlit-in-Snowflake app & Snow CLI manifest.

---

## Quick Start (Local + Neon Cloud PostgreSQL)

```powershell
# 1. Clone and enter the project
git clone https://github.com/Expressduro/payguard-cortex.git
cd payguard-cortex

# 2. Configure environment
copy .env.example .env
# Edit .env with your DATABASE_URL (Neon PG) or set EXECUTION_BACKEND=local for SQLite,
# and add your LLM key (Groq / Gemini / OpenRouter). Set ENABLE_DEMO_AUTH=true for local demo roles.

# 3. Install dependencies
python -m pip install -r requirements.txt

# 4. Seed data, materialize Dynamic Tables, train ML model, detect anomalies & run evals
python scripts/bootstrap.py

# 5. Launch the Interactive Landing Page & Executive Command Center
python -m uvicorn src.api.server:app --host 127.0.0.1 --port 8090
```

Open **`http://127.0.0.1:8090`** to explore the 7-section interactive landing page (including the auto-playing 5-chapter workflow demo) and the 5-tab Executive Command Center (**Brain Copilot**, **Risk Radar & What-If**, **OWASP Red-Team Lab**, **Governance & MCP**, and **Maker-Checker HITL**).

---

## Testing & Verification

```powershell
# Run full 11-test unit, security regression, Maker-Checker, MCP & FastAPI E2E suite
python -m pytest

# Run the 18-case Golden + OWASP Red-Team Evaluation & Promotion Gate suite
python evals/run_eval.py
```

| Verification Suite | Status | Highlights |
| :--- | :--- | :--- |
| **Pytest E2E & Security Suite** | **11 / 11 Passed** | Non-destructive startup, public signup `403` lockdown, 0.0000 What-If drift across all 150 accounts, hallucination rejection, Base64/Unicode/Indirect-RAG firewall, MCP PII redaction, zero raw PII in audit logs, Maker-Checker intent-hash verification & replay lock (`409`) |
| **18-Case Golden + Red-Team Eval** | **`PASSED_FOR_PRODUCTION`** | 100% agent routing accuracy, 100% fact recall, 100% OWASP red-team block rate (10/10), dry-run HITL isolation |

---

## Project Structure

```text
payguard-cortex/
├── src/
│   ├── agents/          # Brain Orchestrator, 5 Specialist Agents, Pydantic schemas
│   ├── api/             # FastAPI server, Security/CSRF/Rate-Limit middleware, REST + /mcp routes
│   ├── auth/            # Argon2id hashing, SHA-256 sessions, RBAC, sliding-window rate limiter
│   ├── data/            # Neon PG (isolated `payguard` schema) & SQLite client + messy data generator
│   ├── governance/      # OWASP prompt-injection firewall, PCI/PII redactor, SOX hash-chained ledger
│   ├── llm/             # Resilient multi-provider async LLM client (Groq -> Gemini -> OpenRouter)
│   ├── mcp/             # JSON-RPC 2.0 MCP Server (HTTP `/mcp` + `stdio`)
│   ├── ml/              # Snowpark-compatible Churn/Expansion classifier & Anomaly Detector
│   └── search/          # Hybrid TF-IDF + metadata Cortex Search mirror
├── snowflake/           # Native Snowflake SQL DDL, Dynamic Tables, Semantic Model YAML, Snowpark ML, SiS
├── public/              # 60fps Long-Form Landing Page, 5-Chapter Demo Cinema & 5-Tab Command Center
├── data/                # 18-case Golden + OWASP Red-Team evaluation dataset
├── evals/               # Automated evaluation harness & Governance Promotion Gate runner
├── scripts/             # End-to-end bootstrap script
└── tests/               # 11-test security regression & E2E pytest suite
```

For deep technical design details, see [ARCHITECTURE.md](ARCHITECTURE.md).
