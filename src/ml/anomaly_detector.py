"""Time-Series Payment Anomaly Detector (mirrors SNOWFLAKE.ML.ANOMALY_DETECTION).

Computes weekday-stratified historical baselines per account and flags abnormal
payment volume collapses or settlement failure rate spikes over the recent 14 days.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime
from typing import Any

import numpy as np

from src.data.database import DatabaseClient, db


def detect_payment_anomalies(database: DatabaseClient | None = None) -> dict[str, Any]:
    """Run seasonal Z-score anomaly detection across all accounts and persist alerts."""
    target_db = database or db
    rows = target_db.query(
        """
        SELECT account_id, txn_date, gross_volume_usd, failure_rate
        FROM GOLD_DAILY_PAYMENT_METRICS
        ORDER BY account_id, txn_date
        """
    )

    by_account: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_account[r["account_id"]].append(r)

    alerts: list[tuple[Any, ...]] = []
    for acc_id, series in by_account.items():
        if len(series) < 45:
            continue
        baseline = series[:-14]
        recent = series[-14:]

        # Weekday-stratified volume baseline to avoid weekend false positives
        vol_by_wd: dict[int, list[float]] = defaultdict(list)
        fail_vals: list[float] = []
        for pt in baseline:
            wd = datetime.fromisoformat(pt["txn_date"]).weekday()
            vol_by_wd[wd].append(float(pt["gross_volume_usd"]))
            fail_vals.append(float(pt["failure_rate"]))

        fail_mean = float(np.mean(fail_vals))
        fail_std = max(float(np.std(fail_vals)), 0.004)

        # Track worst volume drop & worst failure spike per account in the recent 14d window
        worst_vol: tuple[float, dict[str, Any], float] | None = None
        worst_fail: tuple[float, dict[str, Any], float] | None = None

        for pt in recent:
            wd = datetime.fromisoformat(pt["txn_date"]).weekday()
            hist_vols = vol_by_wd.get(wd) or [float(p["gross_volume_usd"]) for p in baseline]
            v_mean = float(np.mean(hist_vols))
            v_std = max(float(np.std(hist_vols)), v_mean * 0.06)
            v_obs = float(pt["gross_volume_usd"])
            v_z = (v_obs - v_mean) / v_std
            if v_z <= -2.4:
                if worst_vol is None or v_z < worst_vol[0]:
                    worst_vol = (v_z, pt, v_mean)

            f_obs = float(pt["failure_rate"])
            f_z = (f_obs - fail_mean) / fail_std
            if f_z >= 3.0 and f_obs >= 0.025:
                if worst_fail is None or f_z > worst_fail[0]:
                    worst_fail = (f_z, pt, fail_mean)

        if worst_vol is not None:
            z, pt, exp_v = worst_vol
            aid = f"ANOM-VOL-{hashlib.md5(f'{acc_id}-{pt['txn_date']}'.encode()).hexdigest()[:8]}"
            drop_pct = abs((float(pt["gross_volume_usd"]) - exp_v) / max(exp_v, 1.0)) * 100
            alerts.append(
                (
                    aid,
                    acc_id,
                    "gross_volume_usd",
                    pt["txn_date"],
                    round(float(pt["gross_volume_usd"]), 2),
                    round(exp_v, 2),
                    round(float(z), 2),
                    "CRITICAL" if z <= -3.5 else "HIGH",
                    f"Payment volume dropped {drop_pct:.1f}% below weekday baseline (z={z:.2f}).",
                )
            )

        if worst_fail is not None:
            z, pt, exp_f = worst_fail
            aid = f"ANOM-FAIL-{hashlib.md5(f'{acc_id}-{pt['txn_date']}'.encode()).hexdigest()[:8]}"
            alerts.append(
                (
                    aid,
                    acc_id,
                    "failure_rate",
                    pt["txn_date"],
                    round(float(pt["failure_rate"]), 5),
                    round(exp_f, 5),
                    round(float(z), 2),
                    "CRITICAL" if float(pt["failure_rate"]) >= 0.045 else "HIGH",
                    f"Settlement failure rate spiked to {float(pt['failure_rate'])*100:.2f}% vs {exp_f*100:.2f}% baseline (z={z:.2f}).",
                )
            )

    target_db.execute_write("DELETE FROM ML_ANOMALY_ALERTS")
    target_db.executemany(
        "INSERT INTO ML_ANOMALY_ALERTS VALUES (?,?,?,?,?,?,?,?,?)", alerts
    )
    return {
        "alerts_detected": len(alerts),
        "critical_alerts": sum(1 for a in alerts if a[7] == "CRITICAL"),
    }
