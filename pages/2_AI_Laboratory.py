from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
RESULTS_PATH = ROOT / "models" / "cicids2017" / "comparison_results.json"

st.set_page_config(page_title="NetGuard AI | AI Laboratory", page_icon="🧠", layout="wide")
st.title("AI Laboratory")
st.caption("CIC-IDS2017 · Model training and offline evaluation")

if not RESULTS_PATH.exists():
    st.error("Model comparison results were not found.")
    st.code("python scripts/train_compare_models.py --data-dir data/CIC-IDS-2017/CSVs")
    st.stop()

results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
models = results["models"]

st.success(
    f"{results['dataset']} · {results['rows']:,} sampled rows · "
    f"{results['feature_count']} numeric flow features"
)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Rows evaluated", f"{results['rows']:,}")
c2.metric("Features", results["feature_count"])
c3.metric("Training rows", f"{results['train_rows']:,}")
c4.metric("Test rows", f"{results['test_rows']:,}")

st.subheader("Model performance")
rows = []
for name, metrics in models.items():
    rows.append({
        "Model": name,
        "Accuracy": metrics.get("accuracy"),
        "Attack precision": metrics.get("precision_attack"),
        "Attack recall": metrics.get("recall_attack"),
        "Attack F1": metrics.get("f1_attack"),
        "ROC-AUC": metrics.get("roc_auc"),
    })
metrics_df = pd.DataFrame(rows)
st.dataframe(
    metrics_df.style.format({
        "Accuracy": "{:.2%}",
        "Attack precision": "{:.2%}",
        "Attack recall": "{:.2%}",
        "Attack F1": "{:.2%}",
        "ROC-AUC": lambda value: "—" if pd.isna(value) else f"{value:.2%}",
    }),
    use_container_width=True,
    hide_index=True,
)

metric_columns = st.columns(2)
with metric_columns[0]:
    st.markdown("**Model comparison**")
    chart = metrics_df.melt(
        id_vars="Model",
        value_vars=["Attack precision", "Attack recall", "Attack F1"],
        var_name="Metric",
        value_name="Score",
    )
    fig = px.bar(chart, x="Model", y="Score", color="Metric", barmode="group", range_y=[0, 1])
    fig.update_layout(height=330, margin=dict(l=5, r=5, t=15, b=5))
    st.plotly_chart(fig, use_container_width=True)
with metric_columns[1]:
    st.markdown("**Evaluation split**")
    st.write("The test partition contains 25% of the sampled rows, stratified by BENIGN/ATTACK label.")
    st.write("The supplied result is a preliminary random split, not a day-based or live-network holdout.")

st.subheader("Confusion matrices")
confusion_columns = st.columns(len(models))
for column, (model_name, model_result) in zip(confusion_columns, models.items()):
    with column:
        st.markdown(f"**{model_name}**")
        fig = px.imshow(
            model_result["confusion_matrix"],
            x=["BENIGN", "ATTACK"],
            y=["BENIGN", "ATTACK"],
            text_auto=True,
            labels={"x": "Predicted", "y": "Actual", "color": "Flows"},
            color_continuous_scale="Blues",
        )
        fig.update_layout(height=300, margin=dict(l=5, r=5, t=10, b=5))
        st.plotly_chart(fig, use_container_width=True)

st.subheader("Evaluation methodology")
st.write(results.get("split_method", "Split method not recorded."))
for note in results.get("notes", []):
    st.caption(f"• {note}")

st.info(
    "Important: these are offline benchmark results from a stratified random split. "
    "They are not a guarantee of performance on live traffic. Isolation Forest is "
    "unsupervised and is used as an anomaly signal in the hybrid decision layer, "
    "not as a standalone attack classifier."
)

st.download_button(
    "Download model evaluation (JSON)",
    json.dumps(results, indent=2).encode("utf-8"),
    file_name="netguard_model_evaluation.json",
    mime="application/json",
)
