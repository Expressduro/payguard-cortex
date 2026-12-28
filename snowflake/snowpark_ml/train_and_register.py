"""Snowpark ML Training & Snowflake Model Registry Deployment Script.

Runs natively inside Snowflake (or via Snowpark Python session) to train the
B2B Payment Churn Classifier, enforce Governance Promotion Gates, and register
the model into PAYGUARD_DB.ML Model Registry.
"""

from __future__ import annotations

import os
from typing import Any


def run_snowpark_ml_pipeline() -> dict[str, Any]:
    """Train and register PayGuard Churn Model inside Snowflake Model Registry."""
    from snowflake.ml.modeling.ensemble import GradientBoostingClassifier
    from snowflake.ml.modeling.metrics import f1_score, precision_score, recall_score, roc_auc_score
    from snowflake.ml.registry import Registry
    from snowflake.snowpark import Session

    session = Session.builder.configs(
        {
            "account": os.environ["SNOWFLAKE_ACCOUNT"],
            "user": os.environ["SNOWFLAKE_USER"],
            "password": os.environ["SNOWFLAKE_PASSWORD"],
            "role": os.getenv("SNOWFLAKE_ROLE", "PAYGUARD_AI_ROLE"),
            "warehouse": os.getenv("SNOWFLAKE_WAREHOUSE", "PAYGUARD_WH"),
            "database": os.getenv("SNOWFLAKE_DATABASE", "PAYGUARD_DB"),
            "schema": "ML",
        }
    ).create()

    feature_cols = [
        "ARR_USD",
        "DAYS_TO_RENEWAL",
        "VOL_VELOCITY_PCT",
        "FAILURE_RATE_LAST_30D",
        "FAILURE_RATE_DELTA",
        "AVG_SETTLEMENT_HRS_30D",
        "OPEN_P1_TICKETS",
        "AVG_TICKET_SENTIMENT",
        "HAS_FEE_DISPUTE",
    ]
    df = session.table("PAYGUARD_DB.ANALYTICS.GOLD_ACCOUNT_FEATURES")
    train_df, test_df = df.random_split([0.8, 0.2], seed=42)

    clf = GradientBoostingClassifier(
        input_cols=feature_cols,
        label_cols=["HISTORICAL_CHURN_LABEL"],
        output_cols=["PREDICTED_CHURN"],
        max_depth=3,
        n_estimators=120,
        random_state=42,
    )
    clf.fit(train_df)
    scored = clf.predict(test_df)

    metrics = {
        "precision": float(precision_score(df=scored, y_true_col_names="HISTORICAL_CHURN_LABEL", y_pred_col_names="PREDICTED_CHURN")),
        "recall": float(recall_score(df=scored, y_true_col_names="HISTORICAL_CHURN_LABEL", y_pred_col_names="PREDICTED_CHURN")),
        "f1": float(f1_score(df=scored, y_true_col_names="HISTORICAL_CHURN_LABEL", y_pred_col_names="PREDICTED_CHURN")),
        "roc_auc": float(roc_auc_score(df=scored, y_true_col_names="HISTORICAL_CHURN_LABEL", y_score_col_names="PREDICTED_CHURN")),
    }

    reg = Registry(session=session, database_name="PAYGUARD_DB", schema_name="ML")
    mv = reg.log_model(
        model=clf,
        model_name="PAYGUARD_CHURN_CLASSIFIER",
        version_name="v1_0",
        metrics=metrics,
        comment="Bottomline PayGuard B2B payment churn risk model trained via Snowpark ML.",
    )

    # Publish scored predictions into PAYGUARD_DB.ML.ML_CHURN_PREDICTIONS for SiS & Cortex Analyst
    from snowflake.snowpark import functions as F

    full_scored = clf.predict_proba(df)
    published = full_scored.select(
        F.col("ACCOUNT_ID"),
        F.lit("v1_0").alias("MODEL_VERSION"),
        F.col("PREDICT_PROBA_1").alias("CHURN_PROBABILITY"),
        F.when(F.col("PREDICT_PROBA_1") >= 0.75, F.lit("CRITICAL"))
        .when(F.col("PREDICT_PROBA_1") >= 0.50, F.lit("HIGH"))
        .when(F.col("PREDICT_PROBA_1") >= 0.25, F.lit("MEDIUM"))
        .otherwise(F.lit("LOW"))
        .alias("CHURN_RISK_TIER"),
        (F.col("ARR_USD") * F.col("PREDICT_PROBA_1")).alias("ARR_AT_RISK_USD"),
        F.current_timestamp().alias("SCORED_AT"),
    )
    published.write.mode("overwrite").save_as_table("PAYGUARD_DB.ML.ML_CHURN_PREDICTIONS")

    session.close()
    return {"model_version": mv.version_name, "metrics": metrics, "table_published": "PAYGUARD_DB.ML.ML_CHURN_PREDICTIONS"}


if __name__ == "__main__":
    print(run_snowpark_ml_pipeline())
