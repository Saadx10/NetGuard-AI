"""SQLite persistence for NetGuard alert investigation."""
from __future__ import annotations

import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = "data/netguard_incidents.db"
ALERT_STATUSES = {"ATTACK", "REVIEW", "ANOMALY_REVIEW"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_key TEXT NOT NULL UNIQUE,
    dataset TEXT NOT NULL,
    flow_index INTEGER NOT NULL,
    flow_id TEXT,
    detected_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    source_ip TEXT,
    source_port TEXT,
    destination_ip TEXT,
    destination_port TEXT,
    protocol TEXT,
    packet_count INTEGER,
    traffic_category TEXT,
    behavioral_reason TEXT,
    hybrid_status TEXT NOT NULL,
    severity TEXT NOT NULL,
    rf_attack_probability REAL,
    xgb_attack_probability REAL,
    isolation_forest_anomaly INTEGER,
    explanation TEXT,
    actual_label TEXT,
    investigation_status TEXT NOT NULL DEFAULT 'New'
        CHECK (investigation_status IN ('New','Investigating','Resolved')),
    UNIQUE(dataset, flow_index)
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS incident_explanations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    model_name TEXT NOT NULL,
    feature_rank INTEGER NOT NULL,
    feature_name TEXT NOT NULL,
    feature_value REAL,
    shap_value REAL NOT NULL,
    direction TEXT,
    FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE,
    UNIQUE(incident_id, model_name, feature_rank)
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(investigation_status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_dataset ON incidents(dataset);
"""

MIGRATIONS = {
    "flow_id": "TEXT",
    "protocol": "TEXT",
    "packet_count": "INTEGER",
    "traffic_category": "TEXT",
    "behavioral_reason": "TEXT",
}


def connect(db_path: str | Path = DEFAULT_DB) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)

    existing = {
        row[1] for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
    }
    for column, sql_type in MIGRATIONS.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {column} {sql_type}")
    conn.commit()
    return conn


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, float) and math.isnan(value):
        return None
    text = str(value).strip()
    if text.casefold() in {"nan", "<na>", "nat", "none"}:
        return None
    return text or None


def _number(value: Any) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _detected_at(row: Any) -> str | None:
    timestamp = _number(row.get("flow_end"))
    if timestamp is None:
        return _clean(row.get("detected_at"))
    try:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def persist_incidents(
    results,
    dataset: str,
    db_path: str | Path = DEFAULT_DB,
) -> int:
    """Persist alert/review flows; benign and unsupported flows are not incidents."""
    if results is None or results.empty:
        return 0

    conn = connect(db_path)
    inserted = 0
    for flow_index, row in results.reset_index(drop=True).iterrows():
        status = str(row.get("hybrid_status", ""))
        if status not in ALERT_STATUSES:
            continue

        incident_key = f"{dataset}:{flow_index}"
        cursor = conn.execute(
            """INSERT OR IGNORE INTO incidents (
                incident_key, dataset, flow_index, flow_id, detected_at,
                source_ip, source_port, destination_ip, destination_port,
                protocol, packet_count, traffic_category, behavioral_reason,
                hybrid_status, severity, rf_attack_probability,
                xgb_attack_probability, isolation_forest_anomaly,
                explanation, actual_label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                incident_key,
                dataset,
                int(flow_index),
                _clean(row.get("flow_id")),
                _detected_at(row),
                _clean(row.get("src_ip")),
                _clean(row.get("src_port")),
                _clean(row.get("dst_ip")),
                _clean(row.get("dst_port")),
                _clean(row.get("protocol")),
                int(_number(row.get("packet_count")) or 0),
                _clean(row.get("traffic_category")),
                _clean(row.get("behavioral_reason")),
                status,
                str(row.get("severity", "LOW")),
                _number(row.get("rf_attack_probability")),
                _number(row.get("xgb_attack_probability")),
                (
                    None if _number(row.get("isolation_forest_anomaly")) is None
                    else int(bool(_number(row.get("isolation_forest_anomaly"))))
                ),
                _clean(row.get("explanation")),
                _clean(row.get("actual_label")),
            ),
        )
        inserted += max(0, cursor.rowcount)

    conn.commit()
    conn.close()
    return inserted


def save_explanations(
    dataset: str,
    flow_index: int,
    explanations,
    db_path: str | Path = DEFAULT_DB,
) -> int:
    """Attach a generated SHAP table to its persisted incident, if present."""
    if explanations is None or explanations.empty:
        return 0

    conn = connect(db_path)
    incident = conn.execute(
        "SELECT id FROM incidents WHERE dataset=? AND flow_index=?",
        (dataset, int(flow_index)),
    ).fetchone()
    if incident is None:
        conn.close()
        return 0

    attached = 0
    for _, row in explanations.iterrows():
        model_name = _clean(row.get("model")) or "XGBoost"
        conn.execute(
            """INSERT INTO incident_explanations (
                incident_id, model_name, feature_rank, feature_name,
                feature_value, shap_value, direction
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id, model_name, feature_rank) DO UPDATE SET
                feature_name=excluded.feature_name,
                feature_value=excluded.feature_value,
                shap_value=excluded.shap_value,
                direction=excluded.direction""",
            (
                int(incident["id"]),
                model_name,
                int(row.get("rank", 0)),
                str(row.get("feature", "")),
                _number(row.get("feature_value")),
                _number(row.get("shap_value")) or 0.0,
                _clean(row.get("direction")),
            ),
        )
        attached += 1

    conn.commit()
    conn.close()
    return attached
