"""Fast end-to-end smoke test without requiring Scapy or a live adapter."""
from __future__ import annotations

import warnings
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd

from netguard.flow_engine import CIC_FEATURE_COLUMNS
from netguard.hybrid_detector import HybridDetector
from netguard.pipeline import analyze_packet_records


def packet(
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    *,
    protocol: str = "TCP",
    flags: int = 0,
    payload_length: int = 0,
    ip_version: int = 4,
) -> dict:
    transport_header = 20 if protocol == "TCP" else 8
    ip_header = 40 if ip_version == 6 else 20
    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "proto": protocol,
        "ip_version": ip_version,
        "ip_length": ip_header + transport_header + payload_length,
        "ip_header_length": ip_header,
        "transport_header_length": transport_header,
        "payload_length": payload_length,
        "tcp_flags": flags,
        "tcp_window": 64240 if protocol == "TCP" else None,
        "is_syn": int(protocol == "TCP" and bool(flags & 0x02) and not bool(flags & 0x10)),
        "length": 14 + ip_header + transport_header + payload_length,
    }


def build_demo_records() -> list[dict]:
    base = 1_760_000_000.0
    records: list[dict] = []

    # A small amount of ordinary browsing traffic.
    for index, destination in enumerate(("1.1.1.1", "8.8.8.8", "93.184.216.34")):
        source_port = 51000 + index
        destination_port = (443, 53, 80)[index]
        protocol = "UDP" if destination_port == 53 else "TCP"
        records.append(packet(base + index * 0.2, "192.168.1.20", destination,
                              source_port, destination_port, protocol=protocol,
                              flags=0x02 if protocol == "TCP" else 0))
        if protocol == "TCP":
            records.append(packet(base + index * 0.2 + 0.02, destination,
                                  "192.168.1.20", destination_port, source_port,
                                  flags=0x12))
            records.append(packet(base + index * 0.2 + 0.04, "192.168.1.20",
                                  destination, source_port, destination_port,
                                  flags=0x10))
            records.append(packet(base + index * 0.2 + 0.08, "192.168.1.20",
                                  destination, source_port, destination_port,
                                  flags=0x18, payload_length=180))
            records.append(packet(base + index * 0.2 + 0.12, destination,
                                  "192.168.1.20", destination_port, source_port,
                                  flags=0x18, payload_length=320))
            records.append(packet(base + index * 0.2 + 0.16, "192.168.1.20",
                                  destination, source_port, destination_port,
                                  flags=0x11))
            records.append(packet(base + index * 0.2 + 0.18, destination,
                                  "192.168.1.20", destination_port, source_port,
                                  flags=0x11))
        else:
            records.append(packet(base + index * 0.2 + 0.03, destination,
                                  "192.168.1.20", destination_port, source_port,
                                  protocol="UDP", payload_length=64))

    # One IPv6 TCP flow verifies that IPv6 is retained by the flow engine
    # but bypasses models trained on IPv4-only CIC-IDS2017 traffic.
    records.extend([
        packet(
            base + 9.5, "2001:db8::10", "2001:db8::20", 54000, 443,
            flags=0x02, ip_version=6,
        ),
        packet(
            base + 9.52, "2001:db8::20", "2001:db8::10", 443, 54000,
            flags=0x12, ip_version=6,
        ),
    ])

    # A controlled SYN scan: one source probes many destination ports.
    scanner = "192.168.1.99"
    target = "192.168.1.10"
    for index, destination_port in enumerate(range(20, 55)):
        records.append(packet(
            base + 8.0 + index * 0.035,
            scanner,
            target,
            52000 + index,
            destination_port,
            flags=0x02,
        ))

    return sorted(records, key=lambda row: row["timestamp"])


def main() -> None:
    warnings.filterwarnings("ignore", category=UserWarning)
    print("NETGUARD AI — INTEGRATED SMOKE TEST")
    print("=" * 48)

    records = build_demo_records()
    detector = HybridDetector(model_dir=ROOT / "models" / "cicids2017")
    scored = analyze_packet_records(records, detector, idle_timeout=120, max_duration=120)

    if scored.empty:
        raise SystemExit("FAIL: no flows were generated")

    missing = [name for name in CIC_FEATURE_COLUMNS if name not in scored.columns]
    if missing:
        raise SystemExit(f"FAIL: missing CIC feature columns: {missing}")

    feature_frame = scored[CIC_FEATURE_COLUMNS].apply(
        pd.to_numeric, errors="coerce"
    )
    nan_cells = int(feature_frame.isna().sum().sum())
    infinite_cells = int(np.isinf(feature_frame.to_numpy(dtype=float)).sum())
    if nan_cells or infinite_cells:
        raise SystemExit(
            f"FAIL: invalid model features: NaN={nan_cells}, Inf={infinite_cells}"
        )

    assigned_packets = int(
        pd.to_numeric(scored["packet_count"], errors="coerce").fillna(0).sum()
    )
    if assigned_packets != len(records):
        raise SystemExit(
            f"FAIL: packet accounting mismatch: {len(records)} records, "
            f"{assigned_packets} assigned to flows"
        )

    ipv6_rows = scored[scored["ip_version"] == 6]
    if len(ipv6_rows) != 1:
        raise SystemExit(f"FAIL: expected one retained IPv6 flow, got {len(ipv6_rows)}")
    ipv6_row = ipv6_rows.iloc[0]
    if (
        ipv6_row["hybrid_status"] != "UNSUPPORTED_MODEL_SCOPE"
        or bool(ipv6_row["model_input_supported"])
        or pd.notna(ipv6_row["rf_attack_probability"])
        or pd.notna(ipv6_row["xgb_attack_probability"])
    ):
        raise SystemExit(
            "FAIL: IPv6 flow was not correctly retained and excluded from IPv4 model inference"
        )

    scanner_rows = scored[scored["src_ip"] == "192.168.1.99"]
    scanner_reviews = scanner_rows[scanner_rows["hybrid_status"].isin(["ATTACK", "REVIEW"])]
    if len(scanner_rows) < 12 or scanner_reviews.empty:
        raise SystemExit("FAIL: controlled multi-port scan was not raised for review")

    print(f"Packets processed: {len(records)}")
    print(f"Completed flows: {len(scored)}")
    print(f"CIC feature columns: {len(CIC_FEATURE_COLUMNS)}")
    print(f"Feature NaN cells: {nan_cells}")
    print(f"Feature infinite cells: {infinite_cells}")
    print(f"Packets assigned to flows: {assigned_packets}")
    print(f"IPv6 flows retained but bypassed by IPv4 models: {len(ipv6_rows)}")
    print("Decision counts:")
    print(scored["hybrid_status"].value_counts().to_string())
    print(f"Scanner flows: {len(scanner_rows)}")
    print(f"Scanner flows raised to ATTACK/REVIEW: {len(scanner_reviews)}")
    print("\nPASS: packet → flow → 3-model hybrid decision → behavioral review")


if __name__ == "__main__":
    main()
