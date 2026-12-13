"""Shared packet-to-flow-to-detection pipeline used by every app mode."""
from __future__ import annotations

import time
from typing import Any, Iterable

import numpy as np
import pandas as pd

from netguard.flow_engine import CIC_FEATURE_COLUMNS, FlowEngine

ALERT_STATUSES = {"ATTACK", "REVIEW", "ANOMALY_REVIEW"}
FLOW_METADATA_COLUMNS = [
    "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
    "ip_version", "flow_start", "flow_end", "packet_count", "close_reason",
]


def empty_flow_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=FLOW_METADATA_COLUMNS + CIC_FEATURE_COLUMNS)


def predict_completed_flows(flows: pd.DataFrame, detector: Any) -> pd.DataFrame:
    """Apply the three trained models only to IPv4 TCP/UDP flows."""
    if flows.empty:
        result = flows.copy()
        for column in (
            "rf_attack_probability", "xgb_attack_probability",
            "isolation_forest_anomaly", "hybrid_status", "severity",
            "explanation", "traffic_category", "infrastructure_reason",
            "application_protocol_hint", "normalized_protocol",
            "model_protocol_supported", "model_ip_version_supported",
            "model_input_supported", "model_protocol_reason",
        ):
            result[column] = pd.Series(dtype="object")
        return result

    # The flow engine exports protocol metadata. The detector independently
    # enforces the supplied models' IPv4 TCP/UDP training scope.
    model_input = flows.drop(
        columns=["model_protocol_supported", "model_protocol_reason"],
        errors="ignore",
    )
    predictions = detector.predict(model_input)
    combined = pd.concat(
        [flows.reset_index(drop=True), predictions.reset_index(drop=True)],
        axis=1,
    )
    combined = combined.loc[:, ~combined.columns.duplicated()].copy()
    return combined


def apply_behavioral_rules(
    scored_flows: pd.DataFrame,
    *,
    window_seconds: int = 30,
    port_scan_threshold: int = 12,
    host_probe_threshold: int = 12,
) -> pd.DataFrame:
    """Add conservative cross-flow rules that individual-flow models miss.

    These rules raise REVIEW, never ATTACK. They provide context for patterns
    such as one host touching many ports or probing many destination hosts.
    """
    result = scored_flows.copy()
    if result.empty:
        result["behavioral_alert"] = pd.Series(dtype=bool)
        result["behavioral_reason"] = pd.Series(dtype="object")
        return result

    result["behavioral_alert"] = False
    result["behavioral_reason"] = ""

    required = {"src_ip", "dst_ip", "dst_port", "protocol", "flow_start"}
    if not required.issubset(result.columns):
        return result

    frame = result.copy()
    frame["_time"] = pd.to_numeric(frame["flow_start"], errors="coerce")
    frame["_window"] = np.floor(frame["_time"] / max(1, int(window_seconds)))
    frame["_dst_port"] = pd.to_numeric(frame["dst_port"], errors="coerce")
    frame["protocol"] = frame["protocol"].fillna("OTHER").astype(str).str.upper()

    valid = frame.dropna(subset=["src_ip", "_window"])
    for (source_ip, _window), group in valid.groupby(["src_ip", "_window"], sort=False):
        tcp = group[group["protocol"] == "TCP"]
        if tcp.empty:
            continue

        unique_ports = int(tcp["_dst_port"].dropna().nunique())
        unique_hosts = int(tcp["dst_ip"].nunique())
        flow_count = len(tcp)
        packet_series = (
            tcp["packet_count"] if "packet_count" in tcp
            else pd.Series(0, index=tcp.index)
        )
        syn_series = (
            tcp["SYN Flag Count"] if "SYN Flag Count" in tcp
            else pd.Series(0, index=tcp.index)
        )
        packet_counts = pd.to_numeric(packet_series, errors="coerce").fillna(0)
        syn_counts = pd.to_numeric(syn_series, errors="coerce").fillna(0)
        total_packets = float(packet_counts.sum())
        syn_ratio = float(syn_counts.sum()) / max(total_packets, 1.0)
        mean_packets_per_flow = total_packets / max(flow_count, 1)
        scan_like = syn_ratio >= 0.70 and mean_packets_per_flow <= 3.0
        reasons: list[str] = []

        if (
            scan_like
            and flow_count >= port_scan_threshold
            and unique_ports >= port_scan_threshold
        ):
            reasons.append(
                f"Possible TCP SYN port scan: {source_ip} contacted {unique_ports} "
                f"destination ports within {window_seconds} seconds "
                f"(SYN ratio {syn_ratio:.0%})."
            )

        if (
            scan_like
            and flow_count >= host_probe_threshold
            and unique_hosts >= host_probe_threshold
        ):
            reasons.append(
                f"Possible TCP SYN host probing: {source_ip} contacted {unique_hosts} "
                f"destination hosts within {window_seconds} seconds "
                f"(SYN ratio {syn_ratio:.0%})."
            )

        if not reasons:
            continue

        reason = " ".join(reasons)
        target_indices = tcp.index
        result.loc[target_indices, "behavioral_alert"] = True
        result.loc[target_indices, "behavioral_reason"] = reason

        for index in target_indices:
            current_status = str(result.at[index, "hybrid_status"])
            if current_status != "ATTACK":
                result.at[index, "hybrid_status"] = "REVIEW"
                result.at[index, "severity"] = "MEDIUM"
            existing = str(result.at[index, "explanation"] or "").strip()
            if reason not in existing:
                result.at[index, "explanation"] = (
                    f"{existing} Behavioral rule: {reason}".strip()
                )

    return result


def analyze_packet_records(
    records: Iterable[dict[str, Any]],
    detector: Any,
    *,
    idle_timeout: float = 120.0,
    max_duration: float = 120.0,
) -> pd.DataFrame:
    """Process a finite packet-record collection and score all final flows."""
    engine = FlowEngine(
        idle_timeout=idle_timeout,
        max_duration=max_duration,
        allow_ipv6=True,
    )
    completed: list[dict[str, Any]] = []
    for record in records:
        completed.extend(engine.process_packet(record))
    completed.extend(engine.flush_all())

    if not completed:
        return empty_flow_frame()

    flows = pd.DataFrame.from_records(completed)
    scored = predict_completed_flows(flows, detector)
    scored["flow_index"] = np.arange(len(scored), dtype=int)
    return apply_behavioral_rules(scored)


class LiveFlowSession:
    """Incremental flow processor for a single live-capture session."""

    def __init__(
        self,
        detector: Any,
        *,
        idle_timeout: float = 120.0,
        max_duration: float = 120.0,
    ) -> None:
        self.detector = detector
        self.engine = FlowEngine(
            idle_timeout=idle_timeout,
            max_duration=max_duration,
            allow_ipv6=True,
        )
        self.results = empty_flow_frame()
        self.results["flow_index"] = pd.Series(dtype="int64")
        self.processed_packets = 0
        self.finished = False

    @property
    def active_flow_count(self) -> int:
        return self.engine.active_flow_count

    def _append_completed(self, completed: list[dict[str, Any]]) -> None:
        if not completed:
            return
        flows = pd.DataFrame.from_records(completed)
        scored = predict_completed_flows(flows, self.detector)
        first_index = len(self.results)
        scored["flow_index"] = np.arange(
            first_index, first_index + len(scored), dtype=int
        )
        self.results = pd.concat([self.results, scored], ignore_index=True)
        self.results = apply_behavioral_rules(self.results)

    def update(self, records: Iterable[dict[str, Any]]) -> pd.DataFrame:
        if self.finished:
            return self.results
        completed: list[dict[str, Any]] = []
        for record in records:
            self.processed_packets += 1
            completed.extend(self.engine.process_packet(record))
        completed.extend(self.engine.flush_expired(now=time.time()))
        self._append_completed(completed)
        return self.results

    def finish(self) -> pd.DataFrame:
        if not self.finished:
            self._append_completed(self.engine.flush_all())
            self.finished = True
        return self.results
