# NetGuard AI

**A Windows 11 university prototype for hybrid network intrusion detection and anomaly investigation.**

NetGuard captures packet metadata from a live network adapter or an offline PCAP/PCAPNG file, builds bidirectional flows, extracts 68 CIC-IDS2017-style features, and evaluates model-compatible flows with Random Forest, XGBoost and Isolation Forest. A hybrid decision layer combines supervised-model evidence with conservative cross-flow behavioral rules. Alerts can be investigated, explained with SHAP and stored in SQLite.

> **Scope and safety:** This is an educational research prototype, not a production IDS. Monitor only networks and devices you own or are explicitly authorized to inspect. NetGuard stores packet metadata, not application payload contents. It does not decrypt traffic, block hosts or apply firewall rules.

## Main capabilities

- **Live monitoring:** Scapy/Npcap capture from a selected Windows network adapter.
- **Offline analysis:** PCAP and PCAPNG upload and analysis.
- **Bidirectional flow engine:** 68 CIC-IDS2017-style numerical flow features.
- **Hybrid detection:** Random Forest + XGBoost attack scores and an Isolation Forest anomaly signal.
- **Model-scope gate:** IPv4 TCP/UDP flows are eligible for the supplied CIC-IDS2017 models. IPv6 and other protocols are retained as flows but bypass model inference.
- **Behavioral review:** Cross-flow rules identify possible TCP SYN port scans and host probing. These rules raise `REVIEW`, not a confirmed `ATTACK` verdict.
- **Explainability:** On-demand TreeSHAP explanations for model-compatible flows.
- **Incident management:** SQLite incident history, investigation status, analyst notes and saved SHAP evidence.
- **AI Laboratory:** Offline model metrics and confusion matrices from the supplied evaluation report.
- **Repeatable demo:** A small synthetic PCAP containing ordinary traffic and a controlled 35-port SYN scan.

## Architecture

```text
Live adapter / PCAP / PCAPNG
            |
            v
    Scapy packet parser
    (metadata only)
            |
            v
 Bidirectional FlowEngine
    (68 CIC-style features)
            |
            v
     Model-scope gate
    IPv4 + TCP / UDP only
       /       |        \
      v        v         v
 Random     XGBoost  Isolation
 Forest               Forest
       \       |       /
        \      |      /
         v     v     v
        Hybrid decision layer
      + cross-flow review rules
                 |
                 v
      Streamlit investigation UI
          /       |       \
         v        v        v
       SHAP    SQLite    CSV export
```

## Detection decisions

| Decision | Meaning |
|---|---|
| `ATTACK` | Random Forest and XGBoost both score the flow as an attack. |
| `REVIEW` | The supervised models disagree, or a cross-flow behavioral rule identifies suspicious activity. |
| `ANOMALY_REVIEW` | The supervised models do not raise an attack decision, but Isolation Forest flags an outlier. |
| `BENIGN` | No model or behavioral rule raised an alert. |
| `UNSUPPORTED_MODEL_SCOPE` | The flow is retained, but it is outside the supplied models' IPv4 TCP/UDP training scope. No ML inference is performed. |

A model score is not certainty that an attack occurred. Isolation Forest produces an anomaly signal, not an attack probability. All alerts require human validation.

## Requirements

- Windows 10/11
- Python 3.13
- Npcap for live capture: <https://npcap.com/>
- PowerShell or Command Prompt

The package versions are pinned to match the supplied serialized model artifacts. In particular, the model files were saved with scikit-learn 1.9.1 and XGBoost 3.4.1. Use the versions in `requirements.txt`; changing model-runtime versions can cause compatibility warnings or prediction differences.

## Installation

1. Extract the ZIP to a folder such as `C:\Projects\NetGuard`.
2. Double-click `setup_windows.bat`, or run these commands in PowerShell:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks environment activation for this terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## First: verify the integrated pipeline

Run:

```powershell
python scripts/smoke_test.py
```

This test sends synthetic IPv4 and IPv6 packet records through the flow engine and the three-model decision layer. It checks:

- The 68-feature schema is present and numeric.
- No NaN or infinite model-feature values are produced.
- Every synthetic packet is assigned to a flow.
- IPv6 flows are retained but bypass the IPv4-only model artifacts.
- The controlled multi-port SYN scan is raised for review.

A successful run ends with:

```text
PASS: packet → flow → 3-model hybrid decision → behavioral review
```

## Demonstration 1: offline PCAP (recommended first)

Generate the repeatable capture:

```powershell
python generate_demo_pcap.py
```

Launch the application:

```powershell
streamlit run app.py
```

Open the local Streamlit address printed in the terminal (normally `http://localhost:8501`).

1. Choose **PCAP / PCAPNG analysis**.
2. Upload `data/demo_traffic.pcap`.
3. Click **Analyze capture**.
4. The demo should produce 41 flows: 35 `REVIEW` flows from the controlled scanner and 6 `BENIGN` flows.
5. The flow selector now prioritizes an alert flow. Select a scanner flow and explain the source host, destination ports and behavioral rule.

The demo PCAP is synthetic. It does not transmit packets onto a network.

## Demonstration 2: model comparison

Open **AI Laboratory**.

Explain that the supplied report uses a stratified random 75/25 split of a sampled CIC-IDS2017 dataset. It is a preliminary offline benchmark, not a temporal holdout and not a live-network performance guarantee. Isolation Forest is trained on benign training rows and used as an anomaly signal in the hybrid decision layer.

## Demonstration 3: flow explanation with SHAP

1. Select a model-compatible IPv4 TCP/UDP flow.
2. Compare the Random Forest and XGBoost attack scores.
3. Review the separate Isolation Forest anomaly result.
4. Click **Generate SHAP explanation**.
5. Explain that positive SHAP contributions increase the XGBoost attack score and negative contributions decrease it.

The SHAP table displays original feature values in CIC feature units. SHAP contributions are computed using the model's transformed inputs. SHAP explains the model output; it does not prove malicious activity.

## Demonstration 4: incident investigation

Open **Incident Management** after analyzing the demo PCAP or completing a live session.

1. Select an incident from the queue.
2. Review its source, destination, protocol, packet count, severity and detection explanation.
3. Change its investigation status.
4. Add an analyst note and save.
5. Export the visible incident queue with detection evidence.

The SQLite database is created automatically at `data/netguard_incidents.db` when the application first processes a capture and initializes incident persistence. It is intentionally not pre-populated in this project archive, so old training-import records do not contaminate a fresh demonstration.

## Demonstration 5: live network monitoring

1. Install Npcap from <https://npcap.com/>.
2. Restart the terminal after installation.
3. Run `streamlit run app.py`.
4. Choose **Live network monitoring** and select the active Wi-Fi/Ethernet adapter.
5. Start monitoring on a network you own or are authorized to inspect.
6. Generate ordinary traffic on that device.
7. Stop and finalize the capture.

The flow engine retains IPv6 flows for accounting and investigation. The supplied CIC-IDS2017 models are trained on IPv4 TCP/UDP traffic, so IPv6 flows and other protocols are marked `UNSUPPORTED_MODEL_SCOPE` and bypass ML inference. The dashboard also checks that parsed IP packet records are accounted for by completed flows after finalization.

Live capture on Windows depends on Npcap, adapter selection and permissions. If live capture fails during a presentation, use the offline synthetic PCAP as the deterministic fallback.

## Application pages

- **NetGuard AI:** Live capture, PCAP analysis, flow inspection, hybrid decisions, SHAP and CSV export.
- **AI Laboratory:** CIC-IDS2017 offline evaluation metrics and confusion matrices.
- **Incident Management:** Persistent incident queue, investigation status, analyst notes and detection evidence.
- **Demo Guide:** A short presentation sequence and talking points.

## Model evaluation and limitations

The included `models/cicids2017/comparison_results.json` records a preliminary stratified random 75/25 split on a sampled CIC-IDS2017 dataset. The supplied report contains 49,193 rows and 68 features. This benchmark is useful for comparing the models on the sampled test partition, but it is **not** a temporal or live-network generalization test. Very high random-split scores must not be presented as proof of production detection performance.

Other limitations:

- The supplied models are intended for IPv4 TCP and UDP flows. IPv6 and other protocols are tracked but not scored by these artifacts.
- The flow engine is CICFlowMeter-aligned, not claimed to be bit-for-bit identical. Validate against the exact CICFlowMeter version used to create the training features before making strict equivalence claims.
- CIC-IDS2017 is a benchmark dataset; real deployments need representative local traffic and further validation.
- The prototype does not decrypt traffic, inspect application payload contents, quarantine devices or apply firewall rules.
- `REVIEW` and `ANOMALY_REVIEW` are triage outcomes, not confirmed attacks.

## Retraining (optional)

The full CIC-IDS2017 raw CSV files are not bundled. To retrain, download and place the dataset CSVs under `data/CIC-IDS-2017/CSVs`, then run:

```powershell
python scripts/train_compare_models.py --data-dir data/CIC-IDS-2017/CSVs
```

Back up `models/cicids2017` before retraining if you want to preserve the supplied artifacts.

See `FINAL_AUDIT.md` for the source-audit corrections, verification results and remaining limitations.

## Project structure

```text
NetGuard_Final/
├── app.py
├── capture.py
├── packet_utils.py
├── generate_demo_pcap.py
├── netguard/
│   ├── flow_engine.py
│   ├── hybrid_detector.py
│   ├── pipeline.py
│   ├── incident_db.py
│   └── explainer.py
├── pages/
│   ├── 2_AI_Laboratory.py
│   ├── 3_Incident_Management.py
│   └── 4_Demo_Guide.py
├── models/cicids2017/
│   ├── random_forest.joblib
│   ├── xgboost.joblib
│   ├── isolation_forest.joblib
│   └── comparison_results.json
├── data/
│   └── demo_traffic.pcap
├── scripts/
├── requirements.txt
├── setup_windows.bat
├── README.md
└── FINAL_AUDIT.md
```
