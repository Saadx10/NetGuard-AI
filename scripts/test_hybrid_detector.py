
"""Test the NetGuard hybrid intrusion detector."""

import argparse
import sys

from pathlib import Path

import pandas as pd

# ============================================================
# PROJECT PATH
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from netguard.hybrid_detector import HybridDetector


# ============================================================
# METADATA PRESERVATION
# ============================================================

METADATA_ALIASES = {

    "flow_id": (
        "flow_id",
        "Flow ID",
    ),

    "src_ip": (
        "src_ip",
        "Source IP",
    ),

    "src_port": (
        "src_port",
        "Source Port",
    ),

    "dst_ip": (
        "dst_ip",
        "Destination IP",
    ),

    "dst_port": (
        "dst_port",
        "Destination Port",
    ),

    "protocol": (
        "protocol",
        "proto",
        "Protocol",
    ),

    "ip_version": (
        "ip_version",
        "IP Version",
        "ip version",
    ),

    "packet_count": (
        "packet_count",
        "Packet Count",
    ),

    "close_reason": (
        "close_reason",
        "Close Reason",
    ),

    "timestamp": (
        "Timestamp",
        "timestamp",
    ),
}


def preserve_metadata(df, result):

    for output_name, aliases in METADATA_ALIASES.items():

        source_column = next(
            (
                column
                for column in aliases
                if column in df.columns
            ),
            None,
        )

        if source_column is not None:

            result[output_name] = (
                df[source_column].values
            )

    return result


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="Test NetGuard Hybrid Detection Engine."
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Input flow CSV file.",
    )

    parser.add_argument(
        "--model-dir",
        default=str(
            PROJECT_ROOT / "models" / "cicids2017"
        ),
    )

    parser.add_argument(
        "--rows",
        type=int,
        default=5000,
        help="Maximum number of rows to analyze.",
    )

    parser.add_argument(
        "--output",
        default=str(
            PROJECT_ROOT
            / "data"
            / "hybrid_predictions.csv"
        ),
    )

    args = parser.parse_args()

    # --------------------------------------------------------
    # INPUT PATH
    # --------------------------------------------------------

    input_path = Path(args.input)

    if not input_path.is_absolute():
        input_path = PROJECT_ROOT / input_path

    if not input_path.exists():
        raise SystemExit(
            f"Input file not found: {input_path}"
        )

    # --------------------------------------------------------
    # MODEL PATH
    # --------------------------------------------------------

    model_dir = Path(args.model_dir)

    if not model_dir.is_absolute():
        model_dir = PROJECT_ROOT / model_dir

    if not model_dir.exists():
        raise SystemExit(
            f"Model directory not found: {model_dir}"
        )

    # --------------------------------------------------------
    # OUTPUT PATH
    # --------------------------------------------------------

    output_path = Path(args.output)

    if not output_path.is_absolute():
        output_path = PROJECT_ROOT / output_path

    # --------------------------------------------------------
    # 1. LOAD DATA
    # --------------------------------------------------------

    print("=" * 65)
    print("NETGUARD AI - HYBRID DETECTION TEST")
    print("=" * 65)

    print("\n[1/5] Loading network flows...")

    df = pd.read_csv(
        input_path,
        nrows=args.rows,
        low_memory=False,
    )

    df.columns = [
        str(column).strip()
        for column in df.columns
    ]

    if df.empty:
        raise SystemExit(
            "Input file contains no flows."
        )

    print("Input:", input_path)
    print("Loaded flows:", len(df))

    # --------------------------------------------------------
    # 2. LOAD DETECTOR
    # --------------------------------------------------------

    print("\n[2/5] Loading hybrid detection engine...")

    detector = HybridDetector(
        model_dir=model_dir,
    )

    # --------------------------------------------------------
    # 3. DETECTION
    # --------------------------------------------------------

    print("\n[3/5] Analyzing network flows...")

    predictions = detector.predict(df)

    if len(predictions) != len(df):
        raise RuntimeError(
            "Prediction count does not match input flow count."
        )

    result = predictions.copy()

    # --------------------------------------------------------
    # 4. PRESERVE ORIGINAL DATA
    # --------------------------------------------------------

    label_col = next(
        (
            column
            for column in df.columns
            if column.lower() == "label"
        ),
        None,
    )

    if label_col is not None:

        result["actual_label"] = (
            df[label_col].astype(str).values
        )

    result = preserve_metadata(
        df,
        result,
    )

    # --------------------------------------------------------
    # 5. SAVE RESULTS
    # --------------------------------------------------------

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    result.to_csv(
        output_path,
        index=False,
    )

    # ========================================================
    # REPORT
    # ========================================================

    print("\n[4/5] Detection completed!")

    print("\n========== HYBRID RESULTS ==========")

    # --------------------------------------------------------
    # STATUS
    # --------------------------------------------------------

    print("\nDETECTION DECISIONS:")

    print(
        result["hybrid_status"]
        .value_counts(dropna=False)
        .to_string()
    )

    # --------------------------------------------------------
    # SEVERITY
    # --------------------------------------------------------

    print("\nSEVERITY DISTRIBUTION:")

    print(
        result["severity"]
        .value_counts(dropna=False)
        .to_string()
    )

    # --------------------------------------------------------
    # PROTOCOL DISTRIBUTION
    # --------------------------------------------------------

    print("\nPROTOCOL DISTRIBUTION:")

    print(
        result["normalized_protocol"]
        .value_counts(dropna=False)
        .to_string()
    )

    # --------------------------------------------------------
    # MODEL COMPATIBILITY
    # --------------------------------------------------------

    print("\nMODEL INPUT COMPATIBILITY:")

    print(
        result["model_input_supported"]
        .value_counts(dropna=False)
        .rename(
            index={
                True: "SUPPORTED",
                False: "OUT_OF_SCOPE",
            }
        )
        .to_string()
    )

    # --------------------------------------------------------
    # FLOWS OUTSIDE THE TRAINED MODEL SCOPE
    # --------------------------------------------------------

    unsupported = result[
        result["hybrid_status"] == "UNSUPPORTED_MODEL_SCOPE"
    ]

    print("\nFLOWS OUTSIDE MODEL SCOPE:")

    print(
        "Total:",
        len(unsupported),
    )

    if not unsupported.empty:

        display_columns = [
            column
            for column in [
                "flow_id",
                "src_ip",
                "src_port",
                "dst_ip",
                "dst_port",
                "normalized_protocol",
                "ip_version",
                "model_protocol_reason",
                "hybrid_status",
                "severity",
            ]
            if column in unsupported.columns
        ]

        print(
            unsupported[display_columns].to_string(
                index=False
            )
        )

    # --------------------------------------------------------
    # INFRASTRUCTURE
    # --------------------------------------------------------

    infrastructure = result[
        result["traffic_category"] == "INFRASTRUCTURE"
    ]

    print("\nINFRASTRUCTURE TRAFFIC:")

    print(
        "Total:",
        len(infrastructure),
    )

    if not infrastructure.empty:

        display_columns = [
            column
            for column in [
                "flow_id",
                "normalized_protocol",
                "infrastructure_reason",
                "hybrid_status",
                "severity",
            ]
            if column in infrastructure.columns
        ]

        print(
            infrastructure[display_columns].to_string(
                index=False
            )
        )

    # --------------------------------------------------------
    # FINAL SUMMARY
    # --------------------------------------------------------

    print("\n========== FINAL SUMMARY ==========")

    print("Original flows:", len(df))
    print("Predictions:", len(predictions))

    print(
        "Model-compatible flows:",
        int(result["model_input_supported"].sum()),
    )

    print(
        "Flows outside model scope:",
        int((~result["model_input_supported"]).sum()),
    )

    print(
        "Attack alerts:",
        int((result["hybrid_status"] == "ATTACK").sum()),
    )

    print(
        "Manual reviews:",
        int((result["hybrid_status"] == "REVIEW").sum()),
    )

    print(
        "Anomaly reviews:",
        int(
            (
                result["hybrid_status"] == "ANOMALY_REVIEW"
            ).sum()
        ),
    )

    print("\n[5/5] Results saved.")

    print("Output:", output_path.resolve())

    print("\n====================================")


if __name__ == "__main__":
    main()
