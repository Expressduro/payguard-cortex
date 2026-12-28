-- ============================================================================
-- PayGuard Cortex — 03: Cortex Search Services & Snowflake ML Anomaly Detection
-- ============================================================================

USE DATABASE PAYGUARD_DB;
USE WAREHOUSE PAYGUARD_WH;

-- 1. Unstructured Contract & Support Intelligence Search Service
CREATE OR REPLACE CORTEX SEARCH SERVICE CORTEX.PAYGUARD_CONTRACT_SEARCH
  ON content
  ATTRIBUTES account_id, account_name, doc_type, clause_type, effective_date
  WAREHOUSE = PAYGUARD_WH
  TARGET_LAG = '1 hour'
AS (
    SELECT
        doc_id,
        account_id,
        account_name,
        doc_type,
        clause_type,
        effective_date,
        content
    FROM RAW.RAW_CONTRACT_DOCUMENTS
);

CREATE OR REPLACE CORTEX SEARCH SERVICE CORTEX.PAYGUARD_TICKET_SEARCH
  ON summary
  ATTRIBUTES account_id, severity, category, status, created_date
  WAREHOUSE = PAYGUARD_WH
  TARGET_LAG = '15 minutes'
AS (
    SELECT
        ticket_id,
        account_id,
        severity,
        category,
        status,
        created_date,
        summary
    FROM RAW.RAW_SUPPORT_TICKETS
);

-- 2. Snowflake Native ML Anomaly Detection on Daily Payment Volumes
CREATE OR REPLACE SNOWFLAKE.ML.ANOMALY_DETECTION ML.PAYMENT_VOLUME_ANOMALY_MODEL(
    INPUT_DATA => SYSTEM$QUERY_REFERENCE(
        'SELECT account_id, TO_TIMESTAMP_NTZ(txn_date) AS ts, gross_volume_usd
         FROM ANALYTICS.GOLD_DAILY_PAYMENT_METRICS
         WHERE txn_date < DATEADD(day, -14, CURRENT_DATE())'
    ),
    SERIES_COLNAME => 'ACCOUNT_ID',
    TIMESTAMP_COLNAME => 'TS',
    TARGET_COLNAME => 'GROSS_VOLUME_USD',
    LABEL_COLNAME => ''
);

-- Score recent 14 days for sudden payment volume drops
CREATE OR REPLACE TABLE ML.ML_ANOMALY_ALERTS AS
SELECT
    UUID_STRING() AS alert_id,
    series AS account_id,
    'gross_volume_usd' AS metric_name,
    CAST(ts AS DATE) AS alert_date,
    y AS observed_value,
    forecast AS expected_value,
    distance AS z_score,
    IFF(ABS(distance) >= 3.0, 'CRITICAL', 'HIGH') AS severity,
    'Snowflake ML Anomaly Detection flagged abnormal payment volume deviation.' AS explanation
FROM TABLE(
    ML.PAYMENT_VOLUME_ANOMALY_MODEL!DETECT_ANOMALIES(
        INPUT_DATA => SYSTEM$QUERY_REFERENCE(
            'SELECT account_id, TO_TIMESTAMP_NTZ(txn_date) AS ts, gross_volume_usd
             FROM ANALYTICS.GOLD_DAILY_PAYMENT_METRICS
             WHERE txn_date >= DATEADD(day, -14, CURRENT_DATE())'
        ),
        SERIES_COLNAME => 'ACCOUNT_ID',
        TIMESTAMP_COLNAME => 'TS',
        TARGET_COLNAME => 'GROSS_VOLUME_USD'
    )
)
WHERE is_anomaly = TRUE;
