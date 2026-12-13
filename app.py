from __future__ import annotations

import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from capture import CaptureManager, get_capture_interfaces
from netguard.hybrid_detector import HybridDetector
from netguard.incident_db import persist_incidents, save_explanations
from netguard.pipeline import ALERT_STATUSES, LiveFlowSession, analyze_packet_records
from packet_utils import read_pcap_file

ROOT = Path(__file__).resolve().parent
MODEL_DIR = ROOT / "models" / "cicids2017"
DB_PATH = ROOT / "data" / "netguard_incidents.db"

st.set_page_config(
    page_title="NetGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      .block-container {padding-top: 1.35rem; padding-bottom: 2rem;}
      div[data-testid="stMetric"] {background: rgba(128,128,128,.07); padding: 13px; border-radius: 12px;}
      .ng-subtle {color: #8b949e; font-size: .88rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource

def get_detector() -> HybridDetector:
    return HybridDetector(model_dir=MODEL_DIR)


@st.cache_resource
def get_explainer():
    from netguard.explainer import NetGuardExplainer
    return NetGuardExplainer(model_dir=MODEL_DIR)


@st.cache_resource

def get_capture_manager() -> CaptureManager:
    return CaptureManager(max_packets=50_000)


try:
    detector = get_detector()
except Exception as exc:
    st.error("NetGuard could not load its trained models.")
    st.exception(exc)
    st.info(
        "Check that the three model files exist in models/cicids2017 and "
        "that the installed scikit-learn/XGBoost versions match requirements.txt."
    )
    st.stop()

manager = get_capture_manager()


def _safe_probability(value) -> str:
    try:
        number = float(value)
        if pd.isna(number):
            return "Not evaluated"
        return f"{number:.1%}"
    except (TypeError, ValueError):
        return "Not evaluated"


def render_results(
    results: pd.DataFrame,
    *,
    dataset_id: str,
    source_name: str,
    packet_count: int,
    active_flows: int = 0,
    allow_explain: bool = True,
) -> None:
    if results is None or results.empty:
        st.info("No completed flows have been analyzed yet. Generate traffic or load a capture file.")
        if active_flows:
            st.caption(f"Active flows being tracked: {active_flows}")
        return

    data = results.copy()
    for column, default in {
        "hybrid_status": "UNKNOWN",
        "severity": "INFO",
        "protocol": "OTHER",
        "flow_id": "Unknown",
    }.items():
        if column not in data:
            data[column] = default

    alerts = data[data["hybrid_status"].isin(ALERT_STATUSES)].copy()
    attacks = int((data["hybrid_status"] == "ATTACK").sum())
    reviews = int((data["hybrid_status"] == "REVIEW").sum())
    anomaly_reviews = int((data["hybrid_status"] == "ANOMALY_REVIEW").sum())
    unsupported = int(
        data["hybrid_status"].isin(
            ["UNSUPPORTED_MODEL_SCOPE", "UNSUPPORTED_PROTOCOL"]
        ).sum()
    )

    st.caption(
        f"Source: {source_name}  ·  Dataset ID: {dataset_id}  ·  "
        "CIC-IDS2017 68-feature models  ·  Payload contents are not stored"
    )

    metrics = st.columns(6)
    metrics[0].metric("IP packets", f"{packet_count:,}")
    metrics[1].metric("Completed flows", f"{len(data):,}")
    metrics[2].metric("Attack alerts", f"{attacks:,}")
    metrics[3].metric("Manual reviews", f"{reviews:,}")
    metrics[4].metric("Anomaly reviews", f"{anomaly_reviews:,}")
    metrics[5].metric("Out of model scope", f"{unsupported:,}")

    # At finalization every parsed IP packet should belong to one completed
    # flow. During live capture, packets can still be held by active flows.
    if (
        active_flows == 0
        and source_name != "Live network capture"
        and "packet_count" in data.columns
    ):
        flow_packet_total = int(
            pd.to_numeric(data["packet_count"], errors="coerce")
            .fillna(0)
            .sum()
        )
        difference = int(packet_count) - flow_packet_total
        if difference == 0:
            st.caption(
                f"Packet accounting: all {flow_packet_total:,} parsed IP packet "
                "records are represented in completed flows."
            )
        elif difference > 0:
            st.warning(
                f"Packet accounting: {difference:,} captured IP packet records "
                "are not represented in completed flows. Check capture-buffer "
                "drops and packet/flow parsing."
            )
        else:
            st.warning(
                f"Packet accounting: completed flows contain {-difference:,} "
                "more packets than the capture counter."
            )

    left, middle, right = st.columns((1.35, 1, 1))
    with left:
        st.subheader("Flow activity")
        if "flow_start" in data:
            chart = data.copy()
            chart["time"] = pd.to_datetime(
                pd.to_numeric(chart["flow_start"], errors="coerce"),
                unit="s",
                errors="coerce",
                utc=True,
            )
            chart = chart.dropna(subset=["time"])
            if not chart.empty:
                chart = (
                    chart.set_index("time")
                    .resample("10s")
                    .size()
                    .reset_index(name="flows")
                )
                fig = px.area(chart, x="time", y="flows")
                fig.update_layout(height=270, margin=dict(l=5, r=5, t=15, b=5))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("No usable flow timestamps.")
    with middle:
        st.subheader("Protocol mix")
        protocol_counts = data["protocol"].fillna("OTHER").value_counts().rename_axis("Protocol").reset_index(name="Flows")
        fig = px.pie(protocol_counts, names="Protocol", values="Flows", hole=0.48)
        fig.update_layout(height=270, margin=dict(l=5, r=5, t=15, b=5), showlegend=True)
        st.plotly_chart(fig, use_container_width=True)
    with right:
        st.subheader("Detection decisions")
        status_counts = data["hybrid_status"].value_counts().rename_axis("Decision").reset_index(name="Flows")
        fig = px.bar(status_counts, x="Decision", y="Flows", color="Decision")
        fig.update_layout(height=270, margin=dict(l=5, r=5, t=15, b=5), showlegend=False)
        st.plotly_chart(fig, use_container_width=True)

    st.subheader("Alert queue")
    if alerts.empty:
        st.success("No ATTACK, REVIEW or ANOMALY_REVIEW flows were produced by this capture.")
    else:
        display_columns = [
            "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
            "ip_version", "packet_count", "rf_attack_probability", "xgb_attack_probability",
            "isolation_forest_anomaly", "hybrid_status", "severity",
            "behavioral_reason",
        ]
        display_columns = [column for column in display_columns if column in alerts.columns]
        severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        queue = alerts.copy()
        queue["_severity_order"] = queue["severity"].map(severity_order).fillna(99)
        queue = queue.sort_values(
            ["_severity_order", "hybrid_status"],
            ascending=[True, True],
        )
        st.dataframe(
            queue[display_columns],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Flow investigation")
    flow_options = data["flow_id"].astype(str).tolist()
    status_order = {"ATTACK": 0, "REVIEW": 1, "ANOMALY_REVIEW": 2}
    alert_flows = data[data["hybrid_status"].isin(ALERT_STATUSES)].copy()
    if not alert_flows.empty:
        alert_flows["_status_order"] = (
            alert_flows["hybrid_status"].map(status_order).fillna(99)
        )
        alert_flows = alert_flows.sort_values("_status_order")
        preferred_flow_id = str(alert_flows.iloc[0]["flow_id"])
    else:
        preferred_flow_id = flow_options[0]
    selected_flow_id = st.selectbox(
        "Select a flow",
        flow_options,
        index=flow_options.index(preferred_flow_id),
        key=f"flow_select_{dataset_id}",
    )
    selected = data[data["flow_id"].astype(str) == selected_flow_id].iloc[0]

    detail_left, detail_right = st.columns(2)
    with detail_left:
        st.markdown(f"**{selected.get('flow_id', 'Flow')} — {selected.get('hybrid_status', 'Unknown')}**")
        st.write(
            f"Source: `{selected.get('src_ip', '—')}:{selected.get('src_port', '—')}`"
        )
        st.write(
            f"Destination: `{selected.get('dst_ip', '—')}:{selected.get('dst_port', '—')}`"
        )
        st.write(f"Protocol: **{selected.get('protocol', '—')}**")
        st.write(f"IP version: **IPv{selected.get('ip_version', '—')}**")
        st.write(f"Packets in flow: **{selected.get('packet_count', '—')}**")
        st.write(f"Close reason: **{selected.get('close_reason', '—')}**")
    with detail_right:
        st.metric("Random Forest attack score", _safe_probability(selected.get("rf_attack_probability")))
        st.metric("XGBoost attack score", _safe_probability(selected.get("xgb_attack_probability")))
        anomaly_value = selected.get("isolation_forest_anomaly")
        if anomaly_value is None or pd.isna(anomaly_value):
            st.write("Isolation Forest: **Not evaluated**")
        else:
            st.write(f"Isolation Forest anomaly: **{'Yes' if bool(anomaly_value) else 'No'}**")
        st.write(f"Severity: **{selected.get('severity', '—')}**")

    st.info(str(selected.get("explanation", "No explanation available.")))
    if selected.get("model_protocol_reason"):
        st.caption(str(selected.get("model_protocol_reason")))

    model_input_supported = selected.get(
        "model_input_supported",
        selected.get("model_protocol_supported", False),
    )
    if allow_explain and bool(model_input_supported):
        shap_key = f"{dataset_id}:{selected.get('flow_index', 0)}:XGBoost"
        if st.button("Generate SHAP explanation", type="secondary", key=f"shap_btn_{shap_key}"):
            try:
                with st.spinner("Calculating TreeSHAP feature contributions..."):
                    one_flow = selected.to_frame().T
                    explanation = get_explainer().explain(
                        one_flow,
                        model_name="XGBoost",
                        max_display=10,
                    )
                    st.session_state.setdefault("shap_cache", {})[shap_key] = explanation
                    if str(selected.get("hybrid_status")) in ALERT_STATUSES:
                        save_explanations(
                            dataset_id,
                            int(selected.get("flow_index", 0)),
                            explanation,
                            DB_PATH,
                        )
            except Exception as exc:
                st.error(f"Could not generate SHAP explanation: {exc}")

        explanation = st.session_state.get("shap_cache", {}).get(shap_key)
        if explanation is not None and not explanation.empty:
            st.markdown("**Top features influencing the XGBoost attack score**")
            chart = explanation.sort_values("shap_value")
            fig = px.bar(
                chart,
                x="shap_value",
                y="feature",
                orientation="h",
                color="direction",
                labels={"shap_value": "SHAP contribution", "feature": "Feature"},
            )
            fig.update_layout(height=360, margin=dict(l=5, r=5, t=10, b=5))
            st.plotly_chart(fig, use_container_width=True)
            st.dataframe(explanation, use_container_width=True, hide_index=True)
            st.caption("SHAP values explain this model's score; they do not prove that a flow is malicious.")
    elif allow_explain:
        st.caption("SHAP is available for model-compatible IPv4 TCP/UDP flows only.")

    with st.expander("All analyzed flows"):
        all_columns = [
            "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
            "ip_version", "packet_count", "close_reason", "rf_attack_probability",
            "xgb_attack_probability", "isolation_forest_anomaly", "hybrid_status",
            "severity", "behavioral_alert", "behavioral_reason",
        ]
        all_columns = [column for column in all_columns if column in data.columns]
        st.dataframe(data[all_columns], use_container_width=True, hide_index=True)

    st.download_button(
        "Download analyzed flows (CSV)",
        data.to_csv(index=False).encode("utf-8"),
        file_name=f"netguard_{dataset_id.replace(':', '_').replace('/', '_')}.csv",
        mime="text/csv",
        key=f"download_{dataset_id}",
    )
    st.caption(
        "Interpretation: ATTACK requires supervised-model consensus. REVIEW can also be raised by "
        "model disagreement or cross-flow behavioral rules. Isolation Forest flags statistical "
        "outliers; an anomaly is not proof of an attack."
    )


def finalize_live_session() -> None:
    manager.stop()
    session = st.session_state.get("live_session")
    if session is None:
        return
    new_records, cursor, dropped = manager.get_records_since(
        st.session_state.get("live_cursor", 0)
    )
    st.session_state["live_cursor"] = cursor
    st.session_state["live_dropped_records"] = (
        st.session_state.get("live_dropped_records", 0) + dropped
    )
    session.update(new_records)
    final_results = session.finish()
    dataset_id = st.session_state.get("live_dataset_id", "LIVE:unknown")
    inserted = persist_incidents(final_results, dataset_id, DB_PATH)
    st.session_state["last_live_results"] = final_results
    st.session_state["last_live_dataset_id"] = dataset_id
    st.session_state["last_live_packet_count"] = manager.total_captured
    st.session_state["last_live_incidents"] = inserted
    st.session_state["last_live_dropped"] = st.session_state.get("live_dropped_records", 0)
    st.session_state["live_session"] = None


st.title("🛡️ NetGuard AI")
st.markdown("**Hybrid network intrusion detection and anomaly investigation**")
st.caption("Scapy · CIC-style 68-feature flow engine · Random Forest · XGBoost · Isolation Forest · SQLite · SHAP")

with st.sidebar:
    st.header("Monitoring source")
    mode = st.radio("Choose a mode", ["PCAP / PCAPNG analysis", "Live network monitoring"])
    st.divider()
    st.markdown("**Detection pipeline**")
    st.write("Random Forest + XGBoost + Isolation Forest")
    st.caption("The supplied CIC-IDS2017 models score IPv4 TCP/UDP flows. IPv6 and other protocols are retained for flow monitoring but bypass model inference. Cross-flow rules raise review alerts, not automatic attack verdicts.")
    st.divider()
    st.markdown("**Privacy**")
    st.caption("Packet metadata only. Application payload contents are not saved.")

if mode == "PCAP / PCAPNG analysis":
    if st.session_state.get("live_session") is not None:
        st.warning("A live capture session is still active. Finalize it before switching to offline analysis.")
        if st.button("Stop and finalize live capture", type="primary"):
            finalize_live_session()
            st.rerun()
        st.stop()

    st.subheader("Offline capture analysis")
    st.write("Upload a packet capture. NetGuard extracts packet metadata, builds bidirectional flows, computes the 68 CIC features and applies the hybrid detector.")
    uploaded = st.file_uploader("Choose a PCAP or PCAPNG file", type=["pcap", "pcapng"])

    if st.button("Analyze capture", type="primary", disabled=uploaded is None):
        suffix = Path(uploaded.name).suffix or ".pcap"
        temp_path = None
        try:
            with st.spinner("Reading packets, building flows and running the three models..."):
                with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
                    temp_file.write(uploaded.getvalue())
                    temp_path = Path(temp_file.name)
                packet_frame = read_pcap_file(temp_path)
                results = analyze_packet_records(packet_frame.to_dict("records"), detector)

            dataset_id = (
                f"PCAP:{Path(uploaded.name).stem}:"
                f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-"
                f"{uuid.uuid4().hex[:6]}"
            )
            inserted = persist_incidents(results, dataset_id, DB_PATH)
            st.session_state["pcap_results"] = results
            st.session_state["pcap_dataset_id"] = dataset_id
            st.session_state["pcap_source_name"] = uploaded.name
            st.session_state["pcap_packet_count"] = len(packet_frame)
            st.session_state["pcap_inserted_incidents"] = inserted
            st.success(
                f"Processed {len(packet_frame):,} IP packets into {len(results):,} flows. "
                f"Saved {inserted:,} alert/review incidents."
            )
        except Exception as exc:
            st.error(f"Capture analysis failed: {exc}")
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    if "pcap_results" in st.session_state:
        render_results(
            st.session_state["pcap_results"],
            dataset_id=st.session_state["pcap_dataset_id"],
            source_name=st.session_state["pcap_source_name"],
            packet_count=st.session_state["pcap_packet_count"],
        )

else:
    st.subheader("Live network monitoring")
    st.warning("Only monitor networks and devices that you own or are explicitly authorized to inspect.")
    if st.session_state.get("live_session") is not None and not manager.is_running():
        st.warning("The previous capture has stopped or encountered an error. Finalize it before starting another session.")
        if st.button("Finalize previous capture"):
            finalize_live_session()
            st.rerun()
        st.stop()
    interfaces = get_capture_interfaces()
    if not interfaces:
        st.error("No network interfaces were found. On Windows, install Npcap and restart the terminal.")
    else:
        labels = [item["label"] for item in interfaces]
        selected_label = st.selectbox("Network adapter", labels)
        selected_interface = next(item["value"] for item in interfaces if item["label"] == selected_label)

        live_session = st.session_state.get("live_session")
        running = manager.is_running()
        start_col, stop_col, status_col = st.columns((1, 1, 2))
        with start_col:
            if st.button("▶ Start monitoring", type="primary", use_container_width=True, disabled=running):
                manager.clear()
                dataset_id = (
                    f"LIVE:{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-"
                    f"{uuid.uuid4().hex[:6]}"
                )
                ok, message = manager.start(selected_interface)
                if ok:
                    st.session_state["live_session"] = LiveFlowSession(detector)
                    st.session_state["live_cursor"] = 0
                    st.session_state["live_dataset_id"] = dataset_id
                    st.session_state["live_dropped_records"] = 0
                    st.success(message)
                    st.rerun()
                else:
                    st.error(message)
        with stop_col:
            if st.button("■ Stop and finalize", use_container_width=True, disabled=st.session_state.get("live_session") is None):
                finalize_live_session()
                st.success(
                    f"Capture finalized. {st.session_state.get('last_live_incidents', 0)} "
                    "alert/review incidents saved."
                )
                st.rerun()
        with status_col:
            st.write(f"**Capture status:** `{manager.status}`")
            if manager.error:
                st.error(manager.error)

        live_session = st.session_state.get("live_session")
        if live_session is not None:
            @st.fragment(run_every=2)
            def live_monitor() -> None:
                session = st.session_state.get("live_session")
                if session is None:
                    return
                new_records, cursor, dropped = manager.get_records_since(
                    st.session_state.get("live_cursor", 0)
                )
                st.session_state["live_cursor"] = cursor
                if dropped:
                    st.session_state["live_dropped_records"] = (
                        st.session_state.get("live_dropped_records", 0) + dropped
                    )
                results = session.update(new_records)
                status_cols = st.columns(3)
                status_cols[0].metric("Capture status", manager.status)
                status_cols[1].metric("IP packets received", f"{manager.total_captured:,}")
                status_cols[2].metric("Active flows", f"{session.active_flow_count:,}")
                if manager.error:
                    st.error(f"Capture error: {manager.error}")
                if st.session_state.get("live_dropped_records", 0):
                    st.warning(
                        f"The bounded packet buffer dropped {st.session_state['live_dropped_records']} "
                        "unprocessed records. Stop and restart with a shorter capture."
                    )
                render_results(
                    results,
                    dataset_id=st.session_state.get("live_dataset_id", "LIVE"),
                    source_name="Live network capture",
                    packet_count=manager.total_captured,
                    active_flows=session.active_flow_count,
                    allow_explain=False,
                )

            live_monitor()
        elif "last_live_results" in st.session_state:
            st.success(
                f"Last live session: {st.session_state.get('last_live_packet_count', 0):,} IP packets, "
                f"{len(st.session_state['last_live_results']):,} flows, "
                f"{st.session_state.get('last_live_incidents', 0):,} incidents saved."
            )
            if st.session_state.get("last_live_dropped", 0):
                st.warning(f"Dropped unprocessed packet records: {st.session_state['last_live_dropped']}")
            render_results(
                st.session_state["last_live_results"],
                dataset_id=st.session_state["last_live_dataset_id"],
                source_name="Finalized live capture",
                packet_count=st.session_state["last_live_packet_count"],
            )
        else:
            st.info("Select your adapter and start monitoring. Completed flows will appear as they close.")

st.divider()
st.caption("NetGuard AI · University research prototype · Not a production IDS · Alerts require human validation.")
