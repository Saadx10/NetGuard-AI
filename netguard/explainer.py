"""On-demand TreeSHAP explanations for supervised CIC-IDS2017 models."""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap


class NetGuardExplainer:
    """Explain an individual flow using the fitted model preprocessing."""

    def __init__(self, model_dir="models/cicids2017"):
        model_dir = Path(model_dir)
        self.bundles = {
            "Random Forest": joblib.load(model_dir / "random_forest.joblib"),
            "XGBoost": joblib.load(model_dir / "xgboost.joblib"),
        }

    @staticmethod
    def _attack_class_index(estimator) -> int:
        classes = list(getattr(estimator, "classes_", []))
        for index, label in enumerate(classes):
            if str(label).strip().upper() == "ATTACK":
                return index
            try:
                if float(label) == 1.0:
                    return index
            except (TypeError, ValueError):
                continue
        raise ValueError(f"Could not identify ATTACK class in {classes}.")

    @staticmethod
    def _positive_class_values(values, attack_index: int):
        if isinstance(values, list):
            if attack_index >= len(values):
                raise ValueError("SHAP output does not contain the ATTACK class.")
            return np.asarray(values[attack_index])
        values = np.asarray(values)
        if values.ndim == 3:
            if attack_index >= values.shape[2]:
                raise ValueError("SHAP output does not contain the ATTACK class.")
            return values[:, :, attack_index]
        return values

    def explain(self, frame, model_name="XGBoost", max_display=10):
        if model_name not in self.bundles:
            raise ValueError("model_name must be 'Random Forest' or 'XGBoost'.")

        bundle = self.bundles[model_name]
        pipeline = bundle["pipeline"]
        feature_names = bundle["feature_columns"]
        missing = [column for column in feature_names if column not in frame.columns]
        if missing:
            raise ValueError(
                f"Input is missing {len(missing)} CIC feature columns: {missing[:10]}"
            )

        X = frame[feature_names].copy()
        for column in X.columns:
            X[column] = pd.to_numeric(X[column], errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)

        imputed = pipeline.named_steps["imputer"].transform(X)
        transformed = imputed
        if "scaler" in pipeline.named_steps:
            transformed = pipeline.named_steps["scaler"].transform(imputed)

        estimator = pipeline.named_steps["model"]
        attack_index = self._attack_class_index(estimator)
        explainer = shap.TreeExplainer(estimator)
        raw_values = explainer.shap_values(transformed)
        shap_values = self._positive_class_values(raw_values, attack_index)
        if shap_values.ndim == 1:
            shap_values = shap_values.reshape(1, -1)

        row_results = []
        for row_position in range(len(X)):
            contributions = shap_values[row_position]
            order = np.argsort(np.abs(contributions))[::-1][:max_display]
            for rank, feature_index in enumerate(order, start=1):
                value = float(contributions[feature_index])
                row_results.append({
                    "row_index": int(X.index[row_position]),
                    "model": model_name,
                    "rank": rank,
                    "feature": feature_names[feature_index],
                    # Keep the displayed value in the original CIC feature
                    # units. SHAP itself is calculated on the transformed
                    # model input, but showing a z-score here is misleading.
                    "feature_value": (
                        float(X.iloc[row_position, feature_index])
                        if pd.notna(X.iloc[row_position, feature_index])
                        and np.isfinite(float(X.iloc[row_position, feature_index]))
                        else float(imputed[row_position, feature_index])
                    ),
                    "shap_value": value,
                    "direction": (
                        "increases_attack_score" if value > 0
                        else "decreases_attack_score"
                    ),
                })
        return pd.DataFrame(row_results)
