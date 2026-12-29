-- ============================================================================
-- PayGuard Cortex — 02: Declarative Dynamic Tables (Messy Raw -> Gold Features)
-- Cleans duplicate batches, imputes NULL rails/currencies, computes 30/60/90d signals
-- ============================================================================

USE DATABASE PAYGUARD_DB;
USE WAREHOUSE PAYGUARD_WH;

CREATE OR REPLACE DYNAMIC TABLE ANALYTICS.GOLD_DAILY_PAYMENT_METRICS
  TARGET_LAG = '15 minutes'
  WAREHOUSE = PAYGUARD_WH
AS
WITH dedup AS (
    SELECT
        t.account_id,
        t.txn_date,
        COALESCE(t.rail_type, a.primary_rail) AS rail_type,
        MAX(t.txn_count) AS txn_count,
        MAX(t.gross_volume_usd) AS gross_volume_usd,
        MAX(t.failed_count) AS failed_count,
        AVG(t.avg_settlement_hrs) AS avg_settlement_hrs
    FROM RAW.RAW_PAYMENT_TRANSACTIONS t
    JOIN RAW.RAW_ACCOUNTS a ON a.account_id = t.account_id
    GROUP BY t.account_id, t.txn_date, COALESCE(t.rail_type, a.primary_rail)
)
SELECT
    account_id,
    txn_date,
    rail_type,
    txn_count,
    ROUND(gross_volume_usd, 2) AS gross_volume_usd,
    failed_count,
    ROUND(failed_count / NULLIF(txn_count, 0), 5) AS failure_rate,
    ROUND(avg_settlement_hrs, 2) AS avg_settlement_hrs
FROM dedup;

CREATE OR REPLACE DYNAMIC TABLE ANALYTICS.GOLD_ACCOUNT_FEATURES
  TARGET_LAG = '30 minutes'
  WAREHOUSE = PAYGUARD_WH
AS
WITH pay_agg AS (
    SELECT
        account_id,
        SUM(IFF(txn_date > DATEADD(day, -30, CURRENT_DATE()), gross_volume_usd, 0)) AS vol_last_30d_usd,
        SUM(IFF(txn_date <= DATEADD(day, -30, CURRENT_DATE()) AND txn_date > DATEADD(day, -60, CURRENT_DATE()), gross_volume_usd, 0)) AS vol_prior_30d_usd,
        SUM(IFF(txn_date > DATEADD(day, -30, CURRENT_DATE()), txn_count, 0)) AS txn_count_last_30d,
        AVG(IFF(txn_date > DATEADD(day, -30, CURRENT_DATE()), failure_rate, NULL)) AS failure_rate_last_30d,
        AVG(IFF(txn_date <= DATEADD(day, -30, CURRENT_DATE()) AND txn_date > DATEADD(day, -60, CURRENT_DATE()), failure_rate, NULL)) AS failure_rate_prior_30d,
        AVG(IFF(txn_date > DATEADD(day, -30, CURRENT_DATE()), avg_settlement_hrs, NULL)) AS avg_settlement_hrs_30d
    FROM ANALYTICS.GOLD_DAILY_PAYMENT_METRICS
    GROUP BY account_id
),
tkt_agg AS (
    SELECT
        account_id,
        SUM(IFF(severity = 'P1' AND LOWER(status) IN ('open', 'escalated'), 1, 0)) AS open_p1_tickets,
        COUNT(*) AS total_tickets_90d,
        AVG(sentiment_score) AS avg_ticket_sentiment,
        MAX(IFF(category = 'FEE_DISPUTE', 1, 0)) AS has_fee_dispute
    FROM RAW.RAW_SUPPORT_TICKETS
    WHERE created_date >= DATEADD(day, -90, CURRENT_DATE())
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
    DATEDIFF(day, CURRENT_DATE(), a.renewal_date) AS days_to_renewal,
    a.notice_window_days,
    DATEDIFF(day, CURRENT_DATE(), DATEADD(day, -a.notice_window_days, a.renewal_date)) AS days_to_notice_deadline,
    a.auto_renew,
    ROUND(COALESCE(p.vol_last_30d_usd, 0), 2) AS vol_last_30d_usd,
    ROUND(COALESCE(p.vol_prior_30d_usd, 0), 2) AS vol_prior_30d_usd,
    ROUND((COALESCE(p.vol_last_30d_usd, 0) - COALESCE(p.vol_prior_30d_usd, 0)) / NULLIF(p.vol_prior_30d_usd, 0), 4) AS vol_velocity_pct,
    COALESCE(p.txn_count_last_30d, 0) AS txn_count_last_30d,
    ROUND(COALESCE(p.failure_rate_last_30d, 0), 5) AS failure_rate_last_30d,
    ROUND(COALESCE(p.failure_rate_prior_30d, 0), 5) AS failure_rate_prior_30d,
    ROUND(COALESCE(p.failure_rate_last_30d, 0) - COALESCE(p.failure_rate_prior_30d, 0), 5) AS failure_rate_delta,
    ROUND(COALESCE(p.avg_settlement_hrs_30d, 0), 2) AS avg_settlement_hrs_30d,
    COALESCE(t.open_p1_tickets, 0) AS open_p1_tickets,
    COALESCE(t.total_tickets_90d, 0) AS total_tickets_90d,
    ROUND(COALESCE(t.avg_ticket_sentiment, 0.2), 3) AS avg_ticket_sentiment,
    COALESCE(t.has_fee_dispute, 0) AS has_fee_dispute,
    a.historical_churn_label,
    a.expansion_propensity_label
FROM RAW.RAW_ACCOUNTS a
LEFT JOIN pay_agg p ON p.account_id = a.account_id
LEFT JOIN tkt_agg t ON t.account_id = a.account_id;
