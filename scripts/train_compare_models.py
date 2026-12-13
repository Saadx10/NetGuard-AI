"""Train the three CIC-IDS2017 models used by the hybrid detector."""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netguard.flow_engine import CIC_FEATURE_COLUMNS

RANDOM_STATE = 42
IDENTIFIER_COLUMNS = ("flow id", "source ip", "destination ip", "timestamp")


def clean_columns(frame: pd.DataFrame) -> pd.DataFrame:
    frame = frame.copy()
    frame.columns = [re.sub(r"\s+", " ", str(column)).strip() for column in frame.columns]
    return frame


def load_balanced_dataset(folder: Path, max_per_class: int, chunksize: int) -> pd.DataFrame:
    files = sorted(folder.glob("*.csv"))
    if not files:
        raise SystemExit(f"No CIC-IDS2017 CSV files found in {folder.resolve()}")

    buckets: dict[str, list[pd.DataFrame]] = {}
    counts: dict[str, int] = {}

    for file_path in files:
        print(f"[LOAD] {file_path.name}")
        for chunk in pd.read_csv(file_path, chunksize=chunksize, low_memory=False):
            chunk = clean_columns(chunk)
            label_column = next((c for c in chunk.columns if c.casefold() == "label"), None)
            if label_column is None:
                raise SystemExit(f"Missing Label column in {file_path.name}")

            chunk[label_column] = chunk[label_column].astype(str).str.strip()
            for label, group in chunk.groupby(label_column):
                remaining = max_per_class - counts.get(label, 0)
                if remaining <= 0:
                    continue
                sample = group.sample(
                    n=min(remaining, len(group)),
                    random_state=RANDOM_STATE,
                )
                buckets.setdefault(label, []).append(sample)
                counts[label] = counts.get(label, 0) + len(sample)

    if not buckets:
        raise SystemExit("No labeled records were loaded from CIC-IDS2017.")

    data = pd.concat(
        [pd.concat(parts, ignore_index=True) for parts in buckets.values()],
        ignore_index=True,
    )
    print("[LOAD] Sampled label counts:", counts)
    return data


def calculate_metrics(y_true, predictions, probabilities, train_seconds, evaluation_seconds):
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    metrics = {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision_attack": float(precision_score(y_true, predictions, zero_division=0)),
        "recall_attack": float(recall_score(y_true, predictions, zero_division=0)),
        "f1_attack": float(f1_score(y_true, predictions, zero_division=0)),
        "confusion_matrix": matrix.tolist(),
        "confusion_matrix_labels": ["BENIGN", "ATTACK"],
        "classification_report": classification_report(
            y_true,
            predictions,
            target_names=["BENIGN", "ATTACK"],
            output_dict=True,
            zero_division=0,
        ),
        "training_seconds": float(train_seconds),
        "evaluation_seconds": float(evaluation_seconds),
    }
    if probabilities is not None:
        try:
            metrics["roc_auc"] = float(roc_auc_score(y_true, probabilities))
        except ValueError:
            metrics["roc_auc"] = None
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train NetGuard AI models on CIC-IDS2017.")
    parser.add_argument("--data-dir", default=str(ROOT / "data" / "CIC-IDS-2017" / "CSVs"))
    parser.add_argument("--output-dir", default=str(ROOT / "models" / "cicids2017"))
    parser.add_argument("--max-per-class", type=int, default=5000)
    parser.add_argument("--chunksize", type=int, default=20000)
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    data = load_balanced_dataset(data_dir, args.max_per_class, args.chunksize)
    label_column = next(column for column in data.columns if column.casefold() == "label")
    original_labels = data[label_column].astype(str).str.strip()
    y = (original_labels.str.upper() != "BENIGN").astype(int)

    drop_columns = [
        column for column in data.columns
        if column == label_column
        or any(identifier in column.casefold() for identifier in IDENTIFIER_COLUMNS)
    ]
    X = data.drop(columns=drop_columns).copy()
    for column in X.columns:
        X[column] = pd.to_numeric(X[column], errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).dropna(axis=1, how="all")

    missing_features = [name for name in CIC_FEATURE_COLUMNS if name not in X.columns]
    if missing_features:
        raise SystemExit(
            "CIC feature schema mismatch. "
            f"Missing required model features: {missing_features}"
        )
    # Ignore extra CICFlowMeter columns that are not part of this model's
    # trained schema, but retain all 68 required features even if constant.
    X = X[CIC_FEATURE_COLUMNS].copy()

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    preprocessing = [
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ]
    models = {
        "Random Forest": Pipeline(preprocessing + [
            ("model", RandomForestClassifier(
                n_estimators=200,
                class_weight="balanced_subsample",
                min_samples_leaf=2,
                random_state=RANDOM_STATE,
                n_jobs=-1,
            )),
        ]),
        "XGBoost": Pipeline(preprocessing + [
            ("model", XGBClassifier(
                n_estimators=200,
                max_depth=6,
                learning_rate=0.08,
                subsample=0.85,
                colsample_bytree=0.85,
                objective="binary:logistic",
                eval_metric="logloss",
                tree_method="hist",
                n_jobs=-1,
                random_state=RANDOM_STATE,
            )),
        ]),
    }

    results = {}
    for name, model in models.items():
        print(f"[TRAIN] {name}")
        started = time.perf_counter()
        model.fit(X_train, y_train)
        train_seconds = time.perf_counter() - started

        started = time.perf_counter()
        prediction = model.predict(X_test)
        probability = model.predict_proba(X_test)[:, 1]
        evaluation_seconds = time.perf_counter() - started
        results[name] = calculate_metrics(
            y_test, prediction, probability, train_seconds, evaluation_seconds
        )

        output_name = name.lower().replace(" ", "_") + ".joblib"
        joblib.dump({
            "pipeline": model,
            "feature_columns": list(X.columns),
            "model_type": name,
            "dataset": "CIC-IDS2017",
            "target": "BENIGN (0) vs ATTACK (1)",
        }, output_dir / output_name)

    print("[TRAIN] Isolation Forest on BENIGN training rows only")
    isolation_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", IsolationForest(
            n_estimators=200,
            contamination=0.03,
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )),
    ])
    benign_training = X_train.loc[y_train == 0]
    started = time.perf_counter()
    isolation_pipeline.fit(benign_training)
    train_seconds = time.perf_counter() - started

    started = time.perf_counter()
    isolation_prediction = (isolation_pipeline.predict(X_test) == -1).astype(int)
    evaluation_seconds = time.perf_counter() - started
    results["Isolation Forest"] = calculate_metrics(
        y_test, isolation_prediction, None, train_seconds, evaluation_seconds
    )
    joblib.dump({
        "pipeline": isolation_pipeline,
        "feature_columns": list(X.columns),
        "model_type": "Isolation Forest",
        "trained_on": "BENIGN only",
        "dataset": "CIC-IDS2017",
    }, output_dir / "isolation_forest.joblib")

    report = {
        "dataset": "CIC-IDS2017",
        "target": "BENIGN (0) vs ATTACK (1)",
        "rows": int(len(X)),
        "feature_count": int(X.shape[1]),
        "features": list(X.columns),
        "original_label_distribution": original_labels.value_counts().to_dict(),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "split_method": "Stratified random 75/25 preliminary split; not temporal generalization",
        "models": results,
        "notes": [
            "Identifier columns and timestamp were excluded.",
            "Imputation and scaling were fitted on training data only.",
            "Random Forest and XGBoost use labeled binary targets.",
            "Isolation Forest was fitted only on benign training records.",
            "This benchmark is not a temporal holdout or a live-network performance guarantee.",
        ],
    }
    report_path = output_dir / "comparison_results.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\nTRAINING COMPLETE")
    for name, metrics in results.items():
        print(
            f"{name}: accuracy={metrics['accuracy']:.4f}, "
            f"attack_precision={metrics['precision_attack']:.4f}, "
            f"attack_recall={metrics['recall_attack']:.4f}, "
            f"attack_f1={metrics['f1_attack']:.4f}"
        )
    print("Model artifacts:", output_dir.resolve())
    print("Evaluation report:", report_path.resolve())


if __name__ == "__main__":
    main()
