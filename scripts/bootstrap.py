"""End-to-end bootstrap script: seed messy data -> materialize Dynamic Tables ->
train & register Snowpark ML model -> run Anomaly Detection -> run Golden Evals."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evals.run_eval import run_full_evaluation
from src.auth.security import seed_demo_users
from src.config import settings
from src.data.database import DatabaseClient, db
from src.data.generator import seed_database
from src.ml.anomaly_detector import detect_payment_anomalies
from src.ml.churn_model import ChurnModelPipeline


def bootstrap_all(
    database: DatabaseClient | None = None,
    run_evals: bool = True,
    seed_demo: bool | None = None,
) -> dict:
    target_db = database or db
    seed_stats = seed_database(database=target_db)
    allow_demo = settings.enable_demo_auth if seed_demo is None else (seed_demo and not settings.production)
    demo_users = seed_demo_users(database=target_db) if allow_demo else 0
    ml_stats = ChurnModelPipeline(database=target_db).train_and_score(model_version="v1.0.0")
    anom_stats = detect_payment_anomalies(database=target_db)
    eval_stats = asyncio.run(run_full_evaluation(database=target_db, use_llm=False)) if run_evals else None
    return {
        "backend": target_db.backend,
        "seed": {**seed_stats, "demo_users_created": demo_users},
        "ml_registry": {
            "model_version": ml_stats["model_version"],
            "status": ml_stats["status"],
            "metrics": ml_stats["metrics"],
            "accounts_scored": ml_stats["accounts_scored"],
        },
        "anomalies": anom_stats,
        "evaluation": {
            "eval_run_id": eval_stats["eval_run_id"],
            "promotion_gate_status": eval_stats["promotion_gate_status"],
            "metrics": eval_stats["metrics"],
        }
        if eval_stats
        else None,
    }


if __name__ == "__main__":
    result = bootstrap_all(run_evals=True)
    print(json.dumps(result, indent=2))
