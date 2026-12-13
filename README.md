# NetGuard AI

**A hybrid AI-powered network intrusion detection and anomaly investigation system.**

NetGuard AI is a Windows-based university prototype that combines machine learning, network flow analysis and behavioral detection to identify suspicious network activity.

It captures packet metadata from live network adapters or offline PCAP/PCAPNG files, extracts 68 CIC-IDS2017-style flow features, and analyzes them using Random Forest, XGBoost and Isolation Forest.

## Features

- **Live Monitoring:** Capture network traffic using Scapy and Npcap.
- **PCAP Analysis:** Analyze offline PCAP and PCAPNG files.
- **Flow Analysis:** Bidirectional flow construction and 68 numerical features.
- **Hybrid Detection:** Combine Random Forest, XGBoost and Isolation Forest.
- **Behavioral Detection:** Identify suspicious activities such as TCP SYN port scans.
- **Explainable AI:** Generate SHAP explanations for model predictions.
- **Incident Management:** Store alerts, investigation status and analyst notes in SQLite.
- **AI Laboratory:** View model evaluation metrics and confusion matrices.

## Architecture

```text
Live Traffic / PCAP
        |
        v
   Packet Parser
        |
        v
   Flow Engine
 (68 Features)
        |
        v
   Model Scope Gate
        |
        v
+----------------------+
|   Random Forest      |
|   XGBoost            |
|   Isolation Forest   |
+----------------------+
        |
        v
 Hybrid Decision Layer
 + Behavioral Rules
        |
        v
   Streamlit Dashboard
     /      |      \
   SHAP   SQLite   CSV
```

## Detection Results

| Decision | Description |
|---|---|
| `ATTACK` | Both supervised models identify the flow as an attack. |
| `REVIEW` | Models disagree or behavioral rules detect suspicious activity. |
| `ANOMALY_REVIEW` | Isolation Forest identifies an unusual flow. |
| `BENIGN` | No detection rule raises an alert. |
| `UNSUPPORTED_MODEL_SCOPE` | Flow is outside the supplied models' IPv4 TCP/UDP scope. |

**Note:** Anomaly scores and model predictions are not proof of malicious activity. Alerts require human validation.

## Requirements

- Windows 10/11
- Python 3.13
- Npcap (required for live capture)
- PowerShell or Command Prompt

The supplied model artifacts use pinned dependencies. Install the versions specified in `requirements.txt`.

## Installation

Clone the repository:

```powershell
git clone https://github.com/Saadx10/NetGuard-AI.git
cd NetGuard-AI
```

Create and activate a virtual environment:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Alternatively, run `setup_windows.bat`.

## Run the Application

First, verify the detection pipeline:

```powershell
python scripts/smoke_test.py
```

Launch the dashboard:

```powershell
streamlit run app.py
```

Open the local address displayed in your terminal, normally:

`http://localhost:8501`

## Quick Demo

A synthetic PCAP is included for testing.

1. Generate the demo traffic:

```powershell
python generate_demo_pcap.py
```

2. Launch the application.
3. Select **PCAP / PCAPNG Analysis**.
4. Upload `data/demo_traffic.pcap`.
5. Click **Analyze Capture**.

The expected result is 41 flows:
- 35 `REVIEW` flows from a controlled SYN scan.
- 6 `BENIGN` flows.

The demo uses synthetic traffic and does not transmit packets onto a network.

## Model Evaluation

The supplied evaluation report is based on a sampled CIC-IDS2017 dataset containing 49,193 rows and 68 features, using a stratified random 75/25 train-test split.

The project includes:

- Random Forest
- XGBoost
- Isolation Forest

Evaluation results are available in:

`models/cicids2017/comparison_results.json`

**Limitations:**
- The benchmark is not a temporal holdout or a guarantee of real-world performance.
- Supplied models support IPv4 TCP/UDP flows only.
- The flow engine is CICFlowMeter-aligned but not guaranteed to be identical.
- Isolation Forest provides an anomaly signal, not an attack probability.
- The system does not decrypt traffic, inspect application payloads, block hosts or apply firewall rules.

## Retraining Models

The CIC-IDS2017 raw dataset is not included.

To retrain, place the dataset CSV files under `data/CIC-IDS-2017/CSVs` and run:

```powershell
python scripts/train_compare_models.py --data-dir data/CIC-IDS-2017/CSVs
```

Back up existing model artifacts before retraining.

## Project Structure

```text
NetGuard-AI/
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
├── scripts/
├── models/
│   └── cicids2017/
├── data/
│   └── demo_traffic.pcap
├── requirements.txt
├── setup_windows.bat
├── README.md
└── FINAL_AUDIT.md
```

## Safety Notice

NetGuard AI is an educational research prototype, not a production IDS.

Use it only on networks and devices you own or are explicitly authorized to monitor. It collects packet metadata rather than application payload contents.
