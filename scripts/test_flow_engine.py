import sys
from pathlib import Path

# Add NetGuard project root to Python import paths.
PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import argparse

import joblib
import numpy as np
import pandas as pd

from scapy.all import IP, TCP, Raw
from scapy.utils import PcapReader

from packet_utils import packet_to_record

from netguard.flow_engine import (
    FlowEngine,
    CIC_FEATURE_COLUMNS,
)


def synthetic_packets():
    """Generate a small TCP conversation for a smoke test."""

    base = 1700000000.0

    definitions = [
        (
            IP(src="10.0.0.10", dst="10.0.0.20")
            / TCP(sport=51520, dport=443, flags="S", window=64240),
            0.00,
        ),
        (
            IP(src="10.0.0.20", dst="10.0.0.10")
            / TCP(sport=443, dport=51520, flags="SA", window=65535),
            0.02,
        ),
        (
            IP(src="10.0.0.10", dst="10.0.0.20")
            / TCP(sport=51520, dport=443, flags="A", window=64240),
            0.04,
        ),
        (
            IP(src="10.0.0.10", dst="10.0.0.20")
            / TCP(sport=51520, dport=443, flags="PA")
            / Raw(load=b"GET / HTTP/1.1"),
            0.08,
        ),
        (
            IP(src="10.0.0.20", dst="10.0.0.10")
            / TCP(sport=443, dport=51520, flags="PA")
            / Raw(load=b"HTTP/1.1 200 OK"),
            0.12,
        ),
        (
            IP(src="10.0.0.10", dst="10.0.0.20")
            / TCP(sport=51520, dport=443, flags="FA"),
            0.20,
        ),
        (
            IP(src="10.0.0.20", dst="10.0.0.10")
            / TCP(sport=443, dport=51520, flags="FA"),
            0.22,
        ),
    ]

    for packet, offset in definitions:
        packet.time = base + offset
        yield packet


def main():

    parser = argparse.ArgumentParser(
        description="Test NetGuard bidirectional flow engine."
    )

    parser.add_argument(
        "--input",
        default=None,
        help="Optional PCAP/PCAPNG input file."
    )

    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Maximum packets to process. 0 means unlimited."
    )

    parser.add_argument(
        "--output",
        default="data/flow_engine_test.csv"
    )

    parser.add_argument(
        "--model",
        default="models/cicids2017/random_forest.joblib"
    )

    args = parser.parse_args()

    print("=" * 60)
    print("NETGUARD AI - FLOW ENGINE TEST")
    print("=" * 60)

    engine = FlowEngine(
        idle_timeout=30,
        max_duration=120,
        activity_threshold=5,
        allow_ipv6=True,
    )

    completed = []
    packet_count = 0
    ip_packet_count = 0

    if args.input:

        input_path = Path(args.input)

        if not input_path.exists():
            raise SystemExit(
                f"PCAP file not found: {input_path}"
            )

        print(f"\nReading PCAP: {input_path}")

        with PcapReader(str(input_path)) as reader:

            for packet in reader:

                packet_count += 1

                record = packet_to_record(packet)

                if record is not None:

                    ip_packet_count += 1

                    completed.extend(
                        engine.process_packet(record)
                    )

                if (
                    args.max_packets > 0
                    and packet_count >= args.max_packets
                ):
                    break

    else:

        print("\nRunning synthetic TCP conversation...")

        for packet in synthetic_packets():

            packet_count += 1

            record = packet_to_record(packet)

            if record is not None:

                ip_packet_count += 1

                completed.extend(
                    engine.process_packet(record)
                )

    completed.extend(engine.flush_all())

    print("\n[1] Packet processing")
    print("Packets read:", packet_count)
    print("IP packets:", ip_packet_count)

    print("\n[2] Flow aggregation")
    print("Completed flows:", len(completed))
    print("Remaining active flows:", engine.active_flow_count)

    if not completed:
        raise SystemExit(
            "No completed flows were generated."
        )

    result = pd.DataFrame(completed)

    print("\n[3] Feature validation")

    assigned_packets = int(
        pd.to_numeric(result["packet_count"], errors="coerce")
        .fillna(0)
        .sum()
    )
    unassigned_packets = ip_packet_count - assigned_packets
    print("Packets assigned to flows:", assigned_packets)
    print("Unassigned IP packets:", unassigned_packets)
    if unassigned_packets != 0:
        raise SystemExit(
            "Packet accounting failed: not every parsed IP packet was assigned to a flow."
        )

    model_path = Path(args.model)

    if model_path.exists():

        bundle = joblib.load(model_path)
        expected_features = bundle["feature_columns"]

    else:

        print("Model artifact not found; using local schema.")
        expected_features = CIC_FEATURE_COLUMNS

    missing = [
        feature for feature in expected_features
        if feature not in result.columns
    ]

    extra = [
        feature for feature in CIC_FEATURE_COLUMNS
        if feature not in expected_features
    ]

    print("Expected model features:", len(expected_features))
    print("Generated CIC features:", len(CIC_FEATURE_COLUMNS))
    print("Missing features:", missing)
    print("Unexpected schema differences:", extra)

    schema_order_matches = expected_features == CIC_FEATURE_COLUMNS
    if missing or not schema_order_matches:
        raise SystemExit("Feature schema validation failed.")

    print("Feature schema order matches:", schema_order_matches)

    feature_frame = result[expected_features].copy()
    for column in expected_features:
        feature_frame[column] = pd.to_numeric(
            feature_frame[column],
            errors="coerce"
        )

    non_numeric_columns = feature_frame.select_dtypes(
        exclude="number"
    ).columns.tolist()
    nan_cells = int(feature_frame.isna().sum().sum())
    infinite_cells = int(
        np.isinf(feature_frame.to_numpy(dtype=float)).sum()
    )
    invalid_rows = int(
        (
            feature_frame.isna().any(axis=1)
            | np.isinf(feature_frame.to_numpy(dtype=float)).any(axis=1)
        ).sum()
    )

    print("Non-numeric feature columns:", non_numeric_columns)
    print("NaN / non-numeric cells:", nan_cells)
    print("Infinite cells:", infinite_cells)
    print("Rows with invalid values:", invalid_rows)

    if non_numeric_columns or nan_cells or infinite_cells or invalid_rows:
        raise SystemExit("Generated CIC features contain invalid values.")

    print("\n[4] Sample flow")

    metadata_columns = [
        "flow_id",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "ip_version",
        "packet_count",
        "close_reason",
    ]

    print(
        result[metadata_columns].to_string(index=False)
    )

    print("\n[5] Feature preview")

    print(
        feature_frame.iloc[0].head(15).to_string()
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    result.to_csv(output_path, index=False)

    print("\nSaved:", output_path.resolve())

    print("\nFLOW ENGINE TEST COMPLETE")


if __name__ == "__main__":
    main()
