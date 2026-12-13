from __future__ import annotations

import argparse
import math
import sys

from pathlib import Path

import pandas as pd

# Add NetGuard project root to Python's import path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from netguard.incident_db import connect

ALERT_STATUSES = {"ATTACK", "REVIEW", "ANOMALY_REVIEW"}

def clean(value):
    if pd.isna(value):
        return None
    return str(value)

def number(value):
    if pd.isna(value):
        return None
    try:
        value = float(value)
        return value if math.isfinite(value) else None
    except (TypeError, ValueError):
        return None

def boolean(value):
    if pd.isna(value):
        return None
    if isinstance(value, bool):
        return int(value)
    text = str(value).strip().casefold()
    if text in {"true", "1", "yes"}:
        return 1
    if text in {"false", "0", "no"}:
        return 0
    return None

def load_shap(path, model_name):
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"SHAP file not found: {p}")
    df = pd.read_csv(p)
    required = {"row_index", "rank", "feature", "feature_value", "shap_value", "direction"}
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"{p} missing columns: {sorted(missing)}")
    grouped = {}
    for _, row in df.iterrows():
        idx = int(row["row_index"])
        grouped.setdefault(idx, []).append({
            "model_name": model_name,
            "feature_rank": int(row["rank"]),
            "feature_name": str(row["feature"]),
            "feature_value": number(row["feature_value"]),
            "shap_value": number(row["shap_value"]) or 0.0,
            "direction": clean(row["direction"]),
        })
    return grouped

def main():
    parser = argparse.ArgumentParser(description="Import hybrid alerts into NetGuard SQLite.")
    parser.add_argument("--predictions", default="data/hybrid_predictions.csv")
    parser.add_argument("--db", default="data/netguard_incidents.db")
    parser.add_argument("--dataset", default="CIC-IDS2017-Friday-PortScan")
    parser.add_argument("--shap-xgb", default=None)
    parser.add_argument("--shap-rf", default=None)
    args = parser.parse_args()

    pred_path = Path(args.predictions)
    if not pred_path.exists():
        raise SystemExit(f"Predictions file not found: {pred_path}")
    df = pd.read_csv(pred_path, low_memory=False)
    required = {"hybrid_status", "severity", "explanation"}
    missing = required - set(df.columns)
    if missing:
        raise SystemExit(f"Predictions CSV missing required columns: {sorted(missing)}")

    xgb_explanations = load_shap(args.shap_xgb, "XGBoost")
    rf_explanations = load_shap(args.shap_rf, "Random Forest")

    conn = connect(args.db)
    inserted = 0
    skipped = 0
    attached = 0

    for flow_index, row in df.iterrows():
        status = str(row["hybrid_status"])
        if status not in ALERT_STATUSES:
            continue

        key = f"{args.dataset}:{flow_index}"
        cur = conn.execute("""
            INSERT OR IGNORE INTO incidents (
                incident_key, dataset, flow_index, detected_at,
                source_ip, source_port, destination_ip, destination_port,
                hybrid_status, severity, rf_attack_probability,
                xgb_attack_probability, isolation_forest_anomaly,
                explanation, actual_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            key, args.dataset, int(flow_index),
            clean(row.get("timestamp")),
            clean(row.get("source_ip")), clean(row.get("source_port")),
            clean(row.get("destination_ip")), clean(row.get("destination_port")),
            status, str(row["severity"]),
            number(row.get("rf_attack_probability")),
            number(row.get("xgb_attack_probability")),
            boolean(row.get("isolation_forest_anomaly")),
            clean(row.get("explanation")),
            clean(row.get("actual_label"))
        ))
        if cur.rowcount == 1:
            inserted += 1
        else:
            skipped += 1

        incident = conn.execute(
            "SELECT id FROM incidents WHERE incident_key = ?", (key,)
        ).fetchone()
        if incident:
            incident_id = incident["id"]
            for explanation in xgb_explanations.get(int(flow_index), []) + rf_explanations.get(int(flow_index), []):
                conn.execute("""
                    INSERT OR IGNORE INTO incident_explanations (
                        incident_id, model_name, feature_rank, feature_name,
                        feature_value, shap_value, direction
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    incident_id, explanation["model_name"],
                    explanation["feature_rank"], explanation["feature_name"],
                    explanation["feature_value"], explanation["shap_value"],
                    explanation["direction"]
                ))
                attached += conn.execute("SELECT changes()").fetchone()[0]

    conn.commit()
    total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    conn.close()

    print("\nINCIDENT IMPORT COMPLETE")
    print(f"Prediction rows read: {len(df)}")
    print(f"New incidents inserted: {inserted}")
    print(f"Existing incidents skipped: {skipped}")
    print(f"SHAP explanation rows attached: {attached}")
    print(f"Total incidents in database: {total}")
    print(f"Database: {Path(args.db).resolve()}")

if __name__ == "__main__":
    main()
