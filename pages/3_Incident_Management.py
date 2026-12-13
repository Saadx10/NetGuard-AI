from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from netguard.incident_db import connect

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "data" / "netguard_incidents.db"

st.set_page_config(page_title="NetGuard AI | Incident Management", page_icon="🛡️", layout="wide")
st.title("Incident Management")
st.caption("Persistent alert tracking · Investigation workflow · SQLite")

if not DB_PATH.exists():
    st.info("No incident database exists yet. Analyze a PCAP or run live monitoring to create one.")
    st.stop()

conn = connect(DB_PATH)
summary = pd.read_sql_query(
    """SELECT
        COUNT(*) AS total,
        SUM(CASE WHEN investigation_status='New' THEN 1 ELSE 0 END) AS new_count,
        SUM(CASE WHEN investigation_status='Investigating' THEN 1 ELSE 0 END) AS investigating_count,
        SUM(CASE WHEN investigation_status='Resolved' THEN 1 ELSE 0 END) AS resolved_count,
        SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) AS high_count
    FROM incidents""",
    conn,
).iloc[0]

cards = st.columns(5)
cards[0].metric("Total incidents", int(summary["total"] or 0))
cards[1].metric("New", int(summary["new_count"] or 0))
cards[2].metric("Investigating", int(summary["investigating_count"] or 0))
cards[3].metric("Resolved", int(summary["resolved_count"] or 0))
cards[4].metric("High severity", int(summary["high_count"] or 0))

st.subheader("Incident queue")
f1, f2, f3 = st.columns(3)
with f1:
    status_filter = st.selectbox("Investigation status", ["All", "New", "Investigating", "Resolved"])
with f2:
    severity_filter = st.selectbox("Severity", ["All", "HIGH", "MEDIUM", "LOW"])
with f3:
    dataset_values = ["All"] + pd.read_sql_query(
        "SELECT DISTINCT dataset FROM incidents ORDER BY dataset DESC", conn
    )["dataset"].dropna().tolist()
    dataset_filter = st.selectbox("Capture / dataset", dataset_values)

query = """SELECT id, created_at, dataset, flow_id, flow_index, source_ip,
    source_port, destination_ip, destination_port, protocol, packet_count,
    traffic_category, behavioral_reason, hybrid_status, severity,
    rf_attack_probability, xgb_attack_probability, isolation_forest_anomaly,
    explanation, actual_label, investigation_status
    FROM incidents WHERE 1=1"""
params: list[str] = []
if status_filter != "All":
    query += " AND investigation_status=?"
    params.append(status_filter)
if severity_filter != "All":
    query += " AND severity=?"
    params.append(severity_filter)
if dataset_filter != "All":
    query += " AND dataset=?"
    params.append(dataset_filter)
query += " ORDER BY CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, id DESC"
incidents = pd.read_sql_query(query, conn, params=params)

if incidents.empty:
    st.info("No incidents match these filters.")
    conn.close()
    st.stop()

queue_columns = [
    "id", "created_at", "dataset", "flow_id", "source_ip",
    "destination_ip", "protocol", "hybrid_status", "severity",
    "investigation_status",
]
st.dataframe(
    incidents[[column for column in queue_columns if column in incidents.columns]],
    use_container_width=True,
    hide_index=True,
)

st.subheader("Investigate an incident")
selected_id = st.selectbox("Incident ID", incidents["id"].astype(int).tolist())
incident = conn.execute("SELECT * FROM incidents WHERE id=?", (int(selected_id),)).fetchone()

left, right = st.columns(2)
with left:
    st.markdown(f"**Incident #{incident['id']} — {incident['hybrid_status']}**")
    st.write("Severity:", incident["severity"])
    st.write("Flow ID:", incident["flow_id"] or f"row {incident['flow_index']}")
    st.write("Source:", f"{incident['source_ip'] or 'Unknown'}:{incident['source_port'] or '?'}")
    st.write("Destination:", f"{incident['destination_ip'] or 'Unknown'}:{incident['destination_port'] or '?'}")
    st.write("Protocol:", incident["protocol"] or "Not recorded")
    st.write("Packets:", incident["packet_count"] if incident["packet_count"] is not None else "Not recorded")
    st.write("Traffic category:", incident["traffic_category"] or "—")
    st.write("Dataset / capture:", incident["dataset"])
    st.write("Detection explanation:", incident["explanation"] or "—")
    st.write("Random Forest attack score:", incident["rf_attack_probability"])
    st.write("XGBoost attack score:", incident["xgb_attack_probability"])
    if incident["isolation_forest_anomaly"] is not None:
        st.write("Isolation Forest anomaly:", bool(incident["isolation_forest_anomaly"]))
    if incident["behavioral_reason"]:
        st.write("Behavioral rule:", incident["behavioral_reason"])
    if incident["actual_label"]:
        st.caption(f"Offline dataset ground-truth label: {incident['actual_label']} (evaluation only)")
with right:
    st.markdown("**Investigation workflow**")
    current_status = incident["investigation_status"]
    new_status = st.selectbox(
        "Update status",
        ["New", "Investigating", "Resolved"],
        index=["New", "Investigating", "Resolved"].index(current_status),
    )
    note = st.text_area("Investigation note", placeholder="Record evidence checked, findings and next action...")
    if st.button("Save investigation update", type="primary"):
        conn.execute(
            "UPDATE incidents SET investigation_status=? WHERE id=?",
            (new_status, int(selected_id)),
        )
        if note.strip():
            conn.execute(
                "INSERT INTO incident_notes (incident_id, note) VALUES (?, ?)",
                (int(selected_id), note.strip()),
            )
        conn.commit()
        conn.close()
        st.success("Incident updated.")
        st.rerun()

st.subheader("SHAP explanations")
shap_rows = pd.read_sql_query(
    """SELECT model_name, feature_rank, feature_name, feature_value, shap_value, direction
    FROM incident_explanations WHERE incident_id=?
    ORDER BY model_name, feature_rank""",
    conn,
    params=(int(selected_id),),
)
if shap_rows.empty:
    st.info("No SHAP explanation is attached. Generate one from the main dashboard for a model-compatible IPv4 TCP/UDP flow.")
else:
    for model_name in shap_rows["model_name"].unique():
        st.markdown(f"**{model_name}**")
        st.dataframe(
            shap_rows[shap_rows["model_name"] == model_name].drop(columns=["model_name"]),
            use_container_width=True,
            hide_index=True,
        )

st.subheader("Investigation notes")
notes = pd.read_sql_query(
    "SELECT created_at, note FROM incident_notes WHERE incident_id=? ORDER BY id DESC",
    conn,
    params=(int(selected_id),),
)
if notes.empty:
    st.caption("No notes recorded.")
else:
    st.dataframe(notes, use_container_width=True, hide_index=True)

st.download_button(
    "Export visible incident queue with detection evidence (CSV)",
    incidents.to_csv(index=False).encode("utf-8"),
    file_name="netguard_incidents.csv",
    mime="text/csv",
)
conn.close()
