-- ============================================================================
-- PayGuard Cortex — 04: Cortex Agent Spec & Governance Control Plane Tables
-- ============================================================================

USE DATABASE PAYGUARD_DB;
USE WAREHOUSE PAYGUARD_WH;

-- Governance Audit Ledger (every multi-agent prompt, SQL, citation & faithfulness score)
CREATE TABLE IF NOT EXISTS GOVERNANCE.GOVERNANCE_AUDIT_LOG (
    trace_id STRING PRIMARY KEY,
    created_at TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    user_query STRING,
    sanitized_query STRING,
    intent STRING,
    agents_invoked STRING,
    sql_queries_json VARIANT,
    citations_count NUMBER,
    faithfulness_score FLOAT,
    pii_redacted_count NUMBER,
    latency_ms NUMBER,
    llm_provider STRING,
    status STRING
);

-- Automated Evaluation Runs & Promotion Gate Results
CREATE TABLE IF NOT EXISTS GOVERNANCE.GOVERNANCE_EVAL_RUNS (
    eval_run_id STRING PRIMARY KEY,
    executed_at TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    ml_f1 FLOAT,
    ml_recall FLOAT,
    ml_roc_auc FLOAT,
    agent_routing_accuracy FLOAT,
    agent_fact_recall FLOAT,
    avg_faithfulness FLOAT,
    adversarial_pass_rate FLOAT,
    promotion_gate_status STRING,
    gate_reasons_json VARIANT
);

-- Human-in-the-Loop Commercial Concession Approval Queue
CREATE TABLE IF NOT EXISTS GOVERNANCE.GOVERNANCE_HITL_QUEUE (
    action_id STRING PRIMARY KEY,
    created_at TIMESTAMP_NTZ DEFAULT CURRENT_TIMESTAMP(),
    account_id STRING,
    account_name STRING,
    action_type STRING,
    arr_at_risk_usd FLOAT,
    proposed_brief STRING,
    recommended_concession STRING,
    status STRING DEFAULT 'PENDING_REVIEW',
    reviewer_notes STRING,
    reviewed_at TIMESTAMP_NTZ
);

-- LLM-as-a-Judge Faithfulness Evaluation Helper using Snowflake Cortex AI
CREATE OR REPLACE FUNCTION GOVERNANCE.JUDGE_FAITHFULNESS(answer_text STRING, evidence_text STRING)
RETURNS VARIANT
LANGUAGE SQL
AS
$$
    PARSE_JSON(
        SNOWFLAKE.CORTEX.COMPLETE(
            'claude-3-5-sonnet',
            CONCAT(
                'You are an AI Governance Judge. Score faithfulness of the ANSWER against EVIDENCE from 0.0 to 1.0. ',
                'Return strictly JSON: {"faithfulness": <float>, "reason": "<short>"}.\n',
                'EVIDENCE:\n', evidence_text, '\n\nANSWER:\n', answer_text
            )
        )
    )
$$;
