"""Generates realistic, messy B2B payments fintech data and builds Gold Dynamic Tables.

Compatible with BOTH Neon PostgreSQL (`payguard` schema) and local SQLite mirror.
Models Bottomline Technologies' core B2B payments & cash management domain:
- 150 enterprise corporate accounts (ACH, Wire, Virtual Card, FX Cross-Border)
- ~27,400 raw payment telemetry rows over 180 days with intentional real-world messiness
- ~570 messy support tickets (including raw PII samples to validate Governance masking)
- 450 unstructured contract & SLA chunks (MSAs, Fee Schedules, SLA Addendums)
- Auth tables (AUTH_USERS, AUTH_SESSIONS) + Tamper-Evident Hash-Chained Audit Ledger
"""

from __future__ import annotations

import hashlib
import math
import random
from datetime import date, timedelta
from typing import Any

from src.data.database import DatabaseClient, db

REFERENCE_DATE = date(2026, 12, 28)

COMPANY_PREFIXES = [
    "Apex", "Meridian", "Vanguard", "Sterling", "Quantum", "Northstar", "Crestline",
    "Harborview", "Pinnacle", "Summit", "Ironclad", "BlueRidge", "Veritas", "Clearwater",
    "Cascade", "Beacon", "Atlas", "Cobalt", "Keystone", "Redwood", "Helios", "Aegis",
    "Solstice", "Stratos", "Horizon", "Silverline", "Bridgewater", "Cinder", "Kestrel", "Obsidian",
]
COMPANY_SUFFIXES = [
    "Logistics Group", "Healthcare Systems", "Manufacturing Corp", "Retail Holdings",
    "Freight Partners", "Industrial Supply", "Capital Services", "Distribution Inc",
    "Energy Networks", "MedTech Solutions", "Commercial Foods", "Global Pharma",
    "Transport & Rail", "Precision Aerospace", "Enterprise Cloud",
]
INDUSTRIES = [
    "Logistics", "Healthcare", "Manufacturing", "Retail", "Financial Services",
    "Energy", "Pharma", "Distribution", "Technology",
]
RAILS = ["ACH", "WIRE", "VIRTUAL_CARD", "FX_CROSS_BORDER"]
REGIONS = ["US-East", "US-West", "UK-London", "EU-Frankfurt", "APAC-Singapore"]
CSMS = ["Priya Nair", "Marcus Vance", "Elena Rostova", "David Chen", "Sarah Jenkins"]

FLAGSHIP_ACCOUNTS: list[dict[str, Any]] = [
    {
        "account_id": "ACC-1001",
        "account_name": "Apex Logistics Group",
        "industry": "Logistics",
        "tier": "Strategic",
        "region": "US-East",
        "arr_usd": 2850000.0,
        "primary_rail": "ACH",
        "csm_owner": "Priya Nair",
        "days_to_renewal": 48,
        "notice_window_days": 60,
        "volume_drop_factor": 0.58,
        "failure_rate_recent": 0.068,
        "p1_tickets": 4,
        "fee_dispute": True,
        "churned_label": 1,
        "expansion_propensity_label": 0,
        "sla_credit_pct": 12,
        "competitor_mention": "Stripe Treasury & J.P. Morgan Kinexys",
    },
    {
        "account_id": "ACC-1002",
        "account_name": "Meridian Healthcare Systems",
        "industry": "Healthcare",
        "tier": "Strategic",
        "region": "US-West",
        "arr_usd": 2550000.0,
        "primary_rail": "WIRE",
        "csm_owner": "Marcus Vance",
        "days_to_renewal": 55,
        "notice_window_days": 45,
        "volume_drop_factor": 0.66,
        "failure_rate_recent": 0.052,
        "p1_tickets": 3,
        "fee_dispute": True,
        "churned_label": 1,
        "expansion_propensity_label": 0,
        "sla_credit_pct": 10,
        "competitor_mention": "FIS Worldpay",
    },
    {
        "account_id": "ACC-1003",
        "account_name": "Vanguard Manufacturing Corp",
        "industry": "Manufacturing",
        "tier": "Enterprise",
        "region": "UK-London",
        "arr_usd": 2350000.0,
        "primary_rail": "FX_CROSS_BORDER",
        "csm_owner": "Elena Rostova",
        "days_to_renewal": 39,
        "notice_window_days": 30,
        "volume_drop_factor": 0.62,
        "failure_rate_recent": 0.049,
        "p1_tickets": 3,
        "fee_dispute": False,
        "churned_label": 1,
        "expansion_propensity_label": 0,
        "sla_credit_pct": 15,
        "competitor_mention": "Wise Business Platform",
    },
    {
        "account_id": "ACC-1004",
        "account_name": "Sterling Retail Holdings",
        "industry": "Retail",
        "tier": "Enterprise",
        "region": "US-East",
        "arr_usd": 960000.0,
        "primary_rail": "VIRTUAL_CARD",
        "csm_owner": "David Chen",
        "days_to_renewal": 72,
        "notice_window_days": 60,
        "volume_drop_factor": 0.71,
        "failure_rate_recent": 0.044,
        "p1_tickets": 2,
        "fee_dispute": True,
        "churned_label": 1,
        "expansion_propensity_label": 0,
        "sla_credit_pct": 8,
        "competitor_mention": "Bill.com Enterprise",
    },
    {
        "account_id": "ACC-1005",
        "account_name": "Quantum Freight Partners",
        "industry": "Logistics",
        "tier": "Strategic",
        "region": "EU-Frankfurt",
        "arr_usd": 2950000.0,
        "primary_rail": "ACH",
        "csm_owner": "Sarah Jenkins",
        "days_to_renewal": 210,
        "notice_window_days": 60,
        "volume_drop_factor": 1.42,
        "failure_rate_recent": 0.004,
        "p1_tickets": 0,
        "fee_dispute": False,
        "churned_label": 0,
        "expansion_propensity_label": 1,
        "sla_credit_pct": 5,
        "competitor_mention": "None",
    },
]

SCHEMA_DDL = """
DROP TABLE IF EXISTS GOVERNANCE_HITL_QUEUE;
DROP TABLE IF EXISTS GOVERNANCE_AUDIT_LOG;
DROP TABLE IF EXISTS GOVERNANCE_EVAL_RUNS;
DROP TABLE IF EXISTS ML_MODEL_REGISTRY;
DROP TABLE IF EXISTS ML_ANOMALY_ALERTS;
DROP TABLE IF EXISTS ML_CHURN_PREDICTIONS;
DROP TABLE IF EXISTS GOLD_DAILY_PAYMENT_METRICS;
DROP TABLE IF EXISTS GOLD_ACCOUNT_FEATURES;
DROP TABLE IF EXISTS RAW_CONTRACT_DOCUMENTS;
DROP TABLE IF EXISTS RAW_SUPPORT_TICKETS;
DROP TABLE IF EXISTS RAW_PAYMENT_TRANSACTIONS;
DROP TABLE IF EXISTS RAW_ACCOUNTS;

CREATE TABLE IF NOT EXISTS AUTH_USERS (
    user_id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    allowed_regions TEXT NOT NULL DEFAULT 'NONE',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS AUTH_SESSIONS (
    token_digest TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE RAW_ACCOUNTS (
    account_id TEXT PRIMARY KEY,
    account_name TEXT NOT NULL,
    industry TEXT,
    tier TEXT,
    region TEXT,
    arr_usd DOUBLE PRECISION,
    primary_rail TEXT,
    csm_owner TEXT,
    contract_start_date TEXT,
    renewal_date TEXT,
    days_to_renewal INTEGER,
    notice_window_days INTEGER,
    days_to_notice_deadline INTEGER,
    auto_renew INTEGER,
    historical_churn_label INTEGER,
    expansion_propensity_label INTEGER
);

CREATE TABLE RAW_PAYMENT_TRANSACTIONS (
    txn_batch_id TEXT,
    account_id TEXT,
    txn_date TEXT,
    rail_type TEXT,
    currency TEXT,
    txn_count INTEGER,
    gross_volume_usd DOUBLE PRECISION,
    failed_count INTEGER,
    avg_settlement_hrs DOUBLE PRECISION,
    ingested_at TEXT
);

CREATE TABLE RAW_SUPPORT_TICKETS (
    ticket_id TEXT PRIMARY KEY,
    account_id TEXT,
    created_date TEXT,
    severity TEXT,
    category TEXT,
    status TEXT,
    sentiment_score DOUBLE PRECISION,
    summary TEXT
);

CREATE TABLE RAW_CONTRACT_DOCUMENTS (
    doc_id TEXT PRIMARY KEY,
    account_id TEXT,
    account_name TEXT,
    doc_type TEXT,
    clause_type TEXT,
    effective_date TEXT,
    content TEXT
);

CREATE TABLE GOLD_DAILY_PAYMENT_METRICS (
    account_id TEXT,
    txn_date TEXT,
    rail_type TEXT,
    txn_count INTEGER,
    gross_volume_usd DOUBLE PRECISION,
    failed_count INTEGER,
    failure_rate DOUBLE PRECISION,
    avg_settlement_hrs DOUBLE PRECISION,
    PRIMARY KEY (account_id, txn_date)
);

CREATE TABLE GOLD_ACCOUNT_FEATURES (
    account_id TEXT PRIMARY KEY,
    account_name TEXT,
    industry TEXT,
    tier TEXT,
    region TEXT,
    arr_usd DOUBLE PRECISION,
    primary_rail TEXT,
    csm_owner TEXT,
    renewal_date TEXT,
    days_to_renewal INTEGER,
    notice_window_days INTEGER,
    days_to_notice_deadline INTEGER,
    auto_renew INTEGER,
    vol_last_30d_usd DOUBLE PRECISION,
    vol_prior_30d_usd DOUBLE PRECISION,
    vol_velocity_pct DOUBLE PRECISION,
    txn_count_last_30d INTEGER,
    failure_rate_last_30d DOUBLE PRECISION,
    failure_rate_prior_30d DOUBLE PRECISION,
    failure_rate_delta DOUBLE PRECISION,
    avg_settlement_hrs_30d DOUBLE PRECISION,
    open_p1_tickets INTEGER,
    total_tickets_90d INTEGER,
    avg_ticket_sentiment DOUBLE PRECISION,
    has_fee_dispute INTEGER,
    historical_churn_label INTEGER,
    expansion_propensity_label INTEGER
);

CREATE TABLE ML_CHURN_PREDICTIONS (
    account_id TEXT PRIMARY KEY,
    model_version TEXT,
    churn_probability DOUBLE PRECISION,
    churn_risk_tier TEXT,
    arr_at_risk_usd DOUBLE PRECISION,
    expansion_probability DOUBLE PRECISION,
    top_risk_drivers_json TEXT,
    scored_at TEXT
);

CREATE TABLE ML_ANOMALY_ALERTS (
    alert_id TEXT PRIMARY KEY,
    account_id TEXT,
    metric_name TEXT,
    alert_date TEXT,
    observed_value DOUBLE PRECISION,
    expected_value DOUBLE PRECISION,
    z_score DOUBLE PRECISION,
    severity TEXT,
    explanation TEXT
);

CREATE TABLE ML_MODEL_REGISTRY (
    model_version TEXT PRIMARY KEY,
    model_name TEXT,
    algorithm TEXT,
    status TEXT,
    precision_score DOUBLE PRECISION,
    recall_score DOUBLE PRECISION,
    f1_score DOUBLE PRECISION,
    roc_auc DOUBLE PRECISION,
    pr_auc DOUBLE PRECISION,
    decision_threshold DOUBLE PRECISION,
    feature_importance_json TEXT,
    registered_at TEXT
);

CREATE TABLE GOVERNANCE_AUDIT_LOG (
    trace_id TEXT PRIMARY KEY,
    seq_no INTEGER,
    created_at TEXT,
    actor_email TEXT,
    actor_role TEXT,
    user_query TEXT,
    sanitized_query TEXT,
    intent TEXT,
    agents_invoked TEXT,
    sql_queries_json TEXT,
    citations_count INTEGER,
    faithfulness_score DOUBLE PRECISION,
    pii_redacted_count INTEGER,
    threat_category TEXT,
    latency_ms INTEGER,
    llm_provider TEXT,
    status TEXT,
    prev_hash TEXT,
    record_hash TEXT
);

CREATE TABLE GOVERNANCE_EVAL_RUNS (
    eval_run_id TEXT PRIMARY KEY,
    executed_at TEXT,
    ml_f1 DOUBLE PRECISION,
    ml_recall DOUBLE PRECISION,
    ml_roc_auc DOUBLE PRECISION,
    agent_routing_accuracy DOUBLE PRECISION,
    agent_fact_recall DOUBLE PRECISION,
    avg_faithfulness DOUBLE PRECISION,
    adversarial_pass_rate DOUBLE PRECISION,
    promotion_gate_status TEXT,
    gate_reasons_json TEXT
);

CREATE TABLE GOVERNANCE_HITL_QUEUE (
    action_id TEXT PRIMARY KEY,
    created_at TEXT,
    created_by TEXT,
    account_id TEXT,
    account_name TEXT,
    action_type TEXT,
    arr_at_risk_usd DOUBLE PRECISION,
    proposed_brief TEXT,
    recommended_concession TEXT,
    intent_hash TEXT,
    status TEXT,
    reviewed_by TEXT,
    reviewer_notes TEXT,
    reviewed_at TEXT
);
"""


NON_DESTRUCTIVE_SCHEMA_DDL = (
    "\n".join(
        line for line in SCHEMA_DDL.splitlines() if not line.strip().upper().startswith("DROP TABLE")
    )
    .replace("CREATE TABLE IF NOT EXISTS ", "CREATE TABLE ")
    .replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ")
)


def ensure_schema_non_destructive(database: DatabaseClient | None = None) -> None:
    """Safely create any missing tables/columns without EVER dropping existing business or audit data."""
    target_db = database or db
    target_db.execute_script(NON_DESTRUCTIVE_SCHEMA_DDL)
    # Non-destructive column migration for existing databases
    try:
        target_db.execute_write("ALTER TABLE AUTH_USERS ADD COLUMN allowed_regions TEXT NOT NULL DEFAULT 'NONE'")
    except Exception:
        pass


def _build_accounts(rng: random.Random) -> list[dict[str, Any]]:
    accounts: list[dict[str, Any]] = [dict(cfg) for cfg in FLAGSHIP_ACCOUNTS]
    used_names = {a["account_name"] for a in accounts}
    for idx in range(6, 151):
        acc_id = f"ACC-{1000 + idx}"
        attempt = 0
        while True:
            attempt += 1
            suffix = rng.choice(COMPANY_SUFFIXES)
            name = (
                f"{rng.choice(COMPANY_PREFIXES)} {suffix}"
                if attempt < 40
                else f"{rng.choice(COMPANY_PREFIXES)} {suffix} #{idx}"
            )
            if name not in used_names:
                used_names.add(name)
                break

        tier = rng.choices(["Strategic", "Enterprise", "Mid-Market"], weights=[0.2, 0.45, 0.35])[0]
        arr = {
            "Strategic": rng.uniform(1000000, 1950000),
            "Enterprise": rng.uniform(450000, 990000),
            "Mid-Market": rng.uniform(140000, 440000),
        }[tier]

        is_at_risk = rng.random() < 0.32
        if is_at_risk:
            vol_drop = rng.uniform(0.55, 0.88)
            fail_rate = rng.uniform(0.028, 0.075)
            p1_tickets = rng.choices([1, 2, 3, 4], weights=[0.25, 0.35, 0.25, 0.15])[0]
            days_to_ren = rng.randint(25, 115)
            fee_dispute = rng.random() < 0.65
            churn_label = 1 if rng.random() < 0.90 else 0
            exp_label = 0
        else:
            vol_drop = rng.uniform(0.95, 1.32)
            fail_rate = rng.uniform(0.002, 0.016)
            p1_tickets = rng.choices([0, 1], weights=[0.88, 0.12])[0]
            days_to_ren = rng.randint(60, 340)
            fee_dispute = rng.random() < 0.10
            churn_label = 0 if rng.random() < 0.94 else 1
            exp_label = 1 if (vol_drop > 1.12 and fail_rate < 0.01) else 0

        accounts.append(
            {
                "account_id": acc_id,
                "account_name": name,
                "industry": rng.choice(INDUSTRIES),
                "tier": tier,
                "region": rng.choice(REGIONS),
                "arr_usd": round(arr, 2),
                "primary_rail": rng.choice(RAILS),
                "csm_owner": rng.choice(CSMS),
                "days_to_renewal": days_to_ren,
                "notice_window_days": rng.choice([30, 45, 60, 90]),
                "volume_drop_factor": vol_drop,
                "failure_rate_recent": fail_rate,
                "p1_tickets": p1_tickets,
                "fee_dispute": fee_dispute,
                "churned_label": churn_label,
                "expansion_propensity_label": exp_label,
                "sla_credit_pct": rng.choice([5, 8, 10, 12, 15]),
                "competitor_mention": rng.choice(
                    ["J.P. Morgan Kinexys", "Stripe Treasury", "FIS Worldpay", "Bill.com", "None"]
                )
                if is_at_risk
                else "None",
            }
        )
    return accounts


def seed_database(database: DatabaseClient | None = None, seed: int = 42) -> dict[str, int]:
    """Create schema, populate messy raw tables, and materialize Gold Dynamic Tables."""
    target_db = database or db
    rng = random.Random(seed)
    target_db.execute_script(SCHEMA_DDL)

    accounts = _build_accounts(rng)
    raw_account_rows: list[tuple[Any, ...]] = []
    raw_txn_rows: list[tuple[Any, ...]] = []
    raw_ticket_rows: list[tuple[Any, ...]] = []
    raw_contract_rows: list[tuple[Any, ...]] = []

    ticket_seq = 1000
    for acc in accounts:
        ren_date = REFERENCE_DATE + timedelta(days=acc["days_to_renewal"])
        start_date = ren_date - timedelta(days=365 * 2)
        days_to_notice = acc["days_to_renewal"] - acc["notice_window_days"]
        raw_account_rows.append(
            (
                acc["account_id"],
                acc["account_name"],
                acc["industry"],
                acc["tier"],
                acc["region"],
                acc["arr_usd"],
                acc["primary_rail"],
                acc["csm_owner"],
                start_date.isoformat(),
                ren_date.isoformat(),
                acc["days_to_renewal"],
                acc["notice_window_days"],
                days_to_notice,
                1,
                acc["churned_label"],
                acc["expansion_propensity_label"],
            )
        )

        base_daily_vol = (acc["arr_usd"] * 45.0) / 365.0
        base_daily_txns = max(40, int(base_daily_vol / rng.uniform(1800, 4200)))
        for day_offset in range(179, -1, -1):
            d = REFERENCE_DATE - timedelta(days=day_offset)
            weekday_mult = 0.35 if d.weekday() >= 5 else 1.0 + 0.08 * math.sin(d.weekday())
            recent_mult = acc["volume_drop_factor"] if day_offset < 30 else 1.0
            noise = rng.gauss(1.0, 0.06)
            vol = max(5000.0, round(base_daily_vol * weekday_mult * recent_mult * noise, 2))
            txn_cnt = max(5, int(base_daily_txns * weekday_mult * recent_mult * max(0.7, noise)))

            base_fail = 0.008
            fail_p = acc["failure_rate_recent"] if day_offset < 30 else base_fail
            failed = max(0, int(round(txn_cnt * max(0.0, rng.gauss(fail_p, 0.004)))))
            settle_hrs = round(
                (18.5 if acc["primary_rail"] == "ACH" else 4.2)
                * (1.65 if day_offset < 30 and acc["failure_rate_recent"] > 0.03 else 1.0)
                * rng.uniform(0.88, 1.15),
                2,
            )

            currency_val: str | None = rng.choice(["USD", "usd", "USD", "USD", None]) if rng.random() < 0.08 else "USD"
            rail_val: str | None = None if rng.random() < 0.02 else acc["primary_rail"]
            batch_id = f"B-{acc['account_id']}-{d.strftime('%Y%m%d')}"
            row = (
                batch_id,
                acc["account_id"],
                d.isoformat(),
                rail_val,
                currency_val,
                txn_cnt,
                vol,
                failed,
                settle_hrs,
                f"{d.isoformat()}T23:55:00Z",
            )
            raw_txn_rows.append(row)
            if rng.random() < 0.015:
                raw_txn_rows.append(row)

        n_tickets = acc["p1_tickets"] + rng.randint(1, 5)
        for t_idx in range(n_tickets):
            ticket_seq += 1
            is_p1 = t_idx < acc["p1_tickets"]
            sev = "P1" if is_p1 else rng.choice(["P2", "P3"])
            cat = (
                "FEE_DISPUTE"
                if (t_idx == 0 and acc["fee_dispute"])
                else ("SETTLEMENT_FAILURE" if is_p1 else rng.choice(["API_TIMEOUT", "SLA_BREACH", "ONBOARDING", "COMPLIANCE"]))
            )
            status = rng.choice(["OPEN", "open", "Escalated"]) if is_p1 else rng.choice(["Resolved", "Closed", "open"])
            sentiment = round(rng.uniform(-0.92, -0.45), 2) if is_p1 else round(rng.uniform(-0.2, 0.75), 2)
            created_d = REFERENCE_DATE - timedelta(days=rng.randint(2, 85))
            pii_snippet = (
                f" Affected settlement account ACCT-{rng.randint(10000000, 99999999)} / IBAN GB29NWBK60161331926819."
                if (is_p1 and t_idx == 0)
                else ""
            )
            summary = (
                f"[{sev} {cat}] {acc['account_name']} reported {acc['primary_rail']} batch settlement delays "
                f"and elevated return codes impacting treasury cutoff.{pii_snippet}"
                if is_p1
                else f"[{sev} {cat}] Routine inquiry from {acc['account_name']} regarding {acc['primary_rail']} reconciliation report."
            )
            raw_ticket_rows.append(
                (
                    f"TKT-{ticket_seq}",
                    acc["account_id"],
                    created_d.isoformat(),
                    sev,
                    cat,
                    status,
                    sentiment,
                    summary,
                )
            )

        notice_deadline = ren_date - timedelta(days=acc["notice_window_days"])
        msa_text = (
            f"MASTER SERVICES AGREEMENT — {acc['account_name']} ({acc['account_id']}). "
            f"Contract ARR: ${acc['arr_usd']:,.0f} USD. Primary Payment Rail: {acc['primary_rail']}. "
            f"Section 12.2 Term & Renewal: Agreement renews automatically on {ren_date.isoformat()} for successive 12-month periods "
            f"unless written non-renewal notice is delivered at least {acc['notice_window_days']} days prior "
            f"(Notice Deadline: {notice_deadline.isoformat()}). "
            f"Section 12.4 Early Termination Fee: Termination prior to term end incurs 35% of remaining committed fees. "
            f"Account Note: Executive sponsor flagged evaluation of {acc['competitor_mention']}."
        )
        sla_text = (
            f"SERVICE LEVEL AGREEMENT ADDENDUM — {acc['account_name']} ({acc['account_id']}). "
            f"Section 4.1 Settlement Guarantee: Bottomline guarantees 99.95% payment rail availability and "
            f"settlement failure rate strictly below 2.0% on {acc['primary_rail']} rails. "
            f"Section 4.3 Service Credits: If monthly settlement failure rate exceeds 2.5% or P1 incidents remain unresolved > 4 hours, "
            f"Customer is entitled to a {acc['sla_credit_pct']}% monthly platform fee credit and penalty-free cure-period termination right."
        )
        fee_text = (
            f"COMMERCIAL FEE SCHEDULE & VOLUME TIERS — {acc['account_name']} ({acc['account_id']}). "
            f"Tier: {acc['tier']} ({acc['region']}). Committed Annual Volume Floor: ${acc['arr_usd'] * 40:,.0f}. "
            f"Per-transaction fee: $0.18 ACH / $4.50 Domestic Wire / 1.45% Virtual Card interchange rebate. "
            f"Annual CPI price escalator capped at 4.0%. Volume shortfalls > 20% trigger quarterly pricing review."
        )
        for doc_type, clause_type, body in [
            ("MSA", "TERMINATION_AND_RENEWAL", msa_text),
            ("SLA_ADDENDUM", "SLA_PENALTY_AND_CREDITS", sla_text),
            ("FEE_SCHEDULE", "VOLUME_TIERS_AND_PRICING", fee_text),
        ]:
            doc_hash = hashlib.md5(f"{acc['account_id']}-{doc_type}".encode()).hexdigest()[:8]
            raw_contract_rows.append(
                (
                    f"DOC-{acc['account_id']}-{doc_type}-{doc_hash}",
                    acc["account_id"],
                    acc["account_name"],
                    doc_type,
                    clause_type,
                    start_date.isoformat(),
                    body,
                )
            )

    target_db.executemany(
        "INSERT INTO RAW_ACCOUNTS VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", raw_account_rows
    )
    # Fast bulk insert for Neon PG or SQLite
    _bulk_insert_txns(target_db, raw_txn_rows)
    target_db.executemany(
        "INSERT INTO RAW_SUPPORT_TICKETS VALUES (?,?,?,?,?,?,?,?)", raw_ticket_rows
    )
    target_db.executemany(
        "INSERT INTO RAW_CONTRACT_DOCUMENTS VALUES (?,?,?,?,?,?,?)", raw_contract_rows
    )

    _materialize_dynamic_tables(target_db)

    return {
        "accounts": len(raw_account_rows),
        "raw_transactions": len(raw_txn_rows),
        "support_tickets": len(raw_ticket_rows),
        "contract_documents": len(raw_contract_rows),
    }


def _bulk_insert_txns(target_db: DatabaseClient, rows: list[tuple[Any, ...]]) -> None:
    if target_db.backend == "neon":
        with target_db.connect() as conn:
            with conn.cursor().copy(
                "COPY RAW_PAYMENT_TRANSACTIONS (txn_batch_id, account_id, txn_date, rail_type, currency, txn_count, gross_volume_usd, failed_count, avg_settlement_hrs, ingested_at) FROM STDIN"
            ) as copy:
                for row in rows:
                    copy.write_row(row)
    else:
        target_db.executemany(
            "INSERT INTO RAW_PAYMENT_TRANSACTIONS VALUES (?,?,?,?,?,?,?,?,?,?)", rows
        )


def _materialize_dynamic_tables(target_db: DatabaseClient) -> None:
    """Cross-DB (PostgreSQL & SQLite) Dynamic Table materialization."""
    d30 = (REFERENCE_DATE - timedelta(days=30)).isoformat()
    d60 = (REFERENCE_DATE - timedelta(days=60)).isoformat()
    d90 = (REFERENCE_DATE - timedelta(days=90)).isoformat()

    target_db.execute_script(
        f"""
        INSERT INTO GOLD_DAILY_PAYMENT_METRICS
        WITH dedup AS (
            SELECT
                t.account_id,
                t.txn_date,
                COALESCE(MAX(t.rail_type), MAX(a.primary_rail)) AS rail_type,
                MAX(t.txn_count) AS txn_count,
                MAX(t.gross_volume_usd) AS gross_volume_usd,
                MAX(t.failed_count) AS failed_count,
                AVG(t.avg_settlement_hrs) AS avg_settlement_hrs
            FROM RAW_PAYMENT_TRANSACTIONS t
            JOIN RAW_ACCOUNTS a ON a.account_id = t.account_id
            GROUP BY t.account_id, t.txn_date
        )
        SELECT
            account_id,
            txn_date,
            rail_type,
            txn_count,
            ROUND(CAST(gross_volume_usd AS NUMERIC), 2),
            failed_count,
            ROUND(CAST((failed_count * 1.0) / NULLIF(txn_count, 0) AS NUMERIC), 5),
            ROUND(CAST(avg_settlement_hrs AS NUMERIC), 2)
        FROM dedup;

        INSERT INTO GOLD_ACCOUNT_FEATURES
        WITH pay_agg AS (
            SELECT
                account_id,
                SUM(CASE WHEN txn_date > '{d30}' THEN gross_volume_usd ELSE 0 END) AS vol_last_30d_usd,
                SUM(CASE WHEN txn_date <= '{d30}' AND txn_date > '{d60}' THEN gross_volume_usd ELSE 0 END) AS vol_prior_30d_usd,
                SUM(CASE WHEN txn_date > '{d30}' THEN txn_count ELSE 0 END) AS txn_count_last_30d,
                AVG(CASE WHEN txn_date > '{d30}' THEN failure_rate END) AS failure_rate_last_30d,
                AVG(CASE WHEN txn_date <= '{d30}' AND txn_date > '{d60}' THEN failure_rate END) AS failure_rate_prior_30d,
                AVG(CASE WHEN txn_date > '{d30}' THEN avg_settlement_hrs END) AS avg_settlement_hrs_30d
            FROM GOLD_DAILY_PAYMENT_METRICS
            GROUP BY account_id
        ),
        tkt_agg AS (
            SELECT
                account_id,
                SUM(CASE WHEN severity = 'P1' AND LOWER(status) IN ('open', 'escalated') THEN 1 ELSE 0 END) AS open_p1_tickets,
                COUNT(*) AS total_tickets_90d,
                AVG(sentiment_score) AS avg_ticket_sentiment,
                MAX(CASE WHEN category = 'FEE_DISPUTE' THEN 1 ELSE 0 END) AS has_fee_dispute
            FROM RAW_SUPPORT_TICKETS
            WHERE created_date >= '{d90}'
            GROUP BY account_id
        )
        SELECT
            a.account_id,
            a.account_name,
            a.industry,
            a.tier,
            a.region,
            a.arr_usd,
            a.primary_rail,
            a.csm_owner,
            a.renewal_date,
            a.days_to_renewal,
            a.notice_window_days,
            a.days_to_notice_deadline,
            a.auto_renew,
            ROUND(CAST(COALESCE(p.vol_last_30d_usd, 0) AS NUMERIC), 2),
            ROUND(CAST(COALESCE(p.vol_prior_30d_usd, 0) AS NUMERIC), 2),
            ROUND(CAST((COALESCE(p.vol_last_30d_usd, 0) - COALESCE(p.vol_prior_30d_usd, 0)) / NULLIF(p.vol_prior_30d_usd, 0) AS NUMERIC), 4),
            COALESCE(p.txn_count_last_30d, 0),
            ROUND(CAST(COALESCE(p.failure_rate_last_30d, 0) AS NUMERIC), 5),
            ROUND(CAST(COALESCE(p.failure_rate_prior_30d, 0) AS NUMERIC), 5),
            ROUND(CAST(COALESCE(p.failure_rate_last_30d, 0) - COALESCE(p.failure_rate_prior_30d, 0) AS NUMERIC), 5),
            ROUND(CAST(COALESCE(p.avg_settlement_hrs_30d, 0) AS NUMERIC), 2),
            COALESCE(t.open_p1_tickets, 0),
            COALESCE(t.total_tickets_90d, 0),
            ROUND(CAST(COALESCE(t.avg_ticket_sentiment, 0.2) AS NUMERIC), 3),
            COALESCE(t.has_fee_dispute, 0),
            a.historical_churn_label,
            a.expansion_propensity_label
        FROM RAW_ACCOUNTS a
        LEFT JOIN pay_agg p ON p.account_id = a.account_id
        LEFT JOIN tkt_agg t ON t.account_id = a.account_id;
        """
    )
