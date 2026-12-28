-- ============================================================================
-- PayGuard Cortex — 00: Raw Landing Tables (Run after 01_setup_and_rbac.sql)
-- ============================================================================

USE DATABASE PAYGUARD_DB;
USE WAREHOUSE PAYGUARD_WH;

CREATE TABLE IF NOT EXISTS RAW.RAW_ACCOUNTS (
    account_id STRING PRIMARY KEY,
    account_name STRING NOT NULL,
    industry STRING,
    tier STRING,
    region STRING,
    arr_usd FLOAT,
    primary_rail STRING,
    csm_owner STRING,
    contract_start_date DATE,
    renewal_date DATE,
    notice_window_days NUMBER,
    auto_renew NUMBER,
    historical_churn_label NUMBER,
    expansion_propensity_label NUMBER
);

CREATE TABLE IF NOT EXISTS RAW.RAW_PAYMENT_TRANSACTIONS (
    txn_batch_id STRING,
    account_id STRING,
    txn_date DATE,
    rail_type STRING,
    currency STRING,
    txn_count NUMBER,
    gross_volume_usd FLOAT,
    failed_count NUMBER,
    avg_settlement_hrs FLOAT,
    ingested_at TIMESTAMP_NTZ
);

CREATE TABLE IF NOT EXISTS RAW.RAW_SUPPORT_TICKETS (
    ticket_id STRING PRIMARY KEY,
    account_id STRING,
    created_date DATE,
    severity STRING,
    category STRING,
    status STRING,
    sentiment_score FLOAT,
    summary STRING WITH MASKING POLICY GOVERNANCE.PII_SETTLEMENT_MASK
);

CREATE TABLE IF NOT EXISTS RAW.RAW_CONTRACT_DOCUMENTS (
    doc_id STRING PRIMARY KEY,
    account_id STRING,
    account_name STRING,
    doc_type STRING,
    clause_type STRING,
    effective_date DATE,
    content STRING WITH MASKING POLICY GOVERNANCE.PII_SETTLEMENT_MASK
);
