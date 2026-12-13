# NetGuard AI — Final Source Audit

## Corrections made

1. **IPv6 packet accounting:** The packet parser already extracted IPv6 packets, but both packet-to-flow pipeline entry points constructed `FlowEngine` with `allow_ipv6=False`. The capture counter therefore included those packet records while the flow engine silently discarded them. IPv6 flow tracking is now enabled. The supplied CIC-IDS2017 models remain restricted to IPv4 TCP/UDP, so IPv6 and other out-of-scope flows are retained but marked `UNSUPPORTED_MODEL_SCOPE` and bypass all three models.
2. **Packet conservation check:** The dashboard reports whether all parsed IP packet records are represented in completed flows after finalization. The flow-engine test and integrated smoke test also fail if packets are not accounted for.
3. **SHAP value clarity:** The SHAP table now displays original CIC feature values (for example, destination port `443`) instead of the standardized z-score passed into the estimator. SHAP contributions still explain the transformed model input.
4. **Incident evidence export:** The Incident Management CSV export now includes the stored explanation, model scores, anomaly flag, traffic category, behavioral reason and offline label where available.
5. **Demo usability:** Flow investigation now defaults to the highest-priority available alert, making the first presentation interaction more useful.
6. **Presentation support:** Added a Streamlit Demo Guide page and corrected the README to describe only files and demos that are actually included.
7. **Clean distribution:** Removed the bundled `.venv`, Python cache files, generated CSV outputs and the old SQLite database. The old database contained 5,339 imported CIC-IDS2017 incidents plus earlier demo/live records, which would have polluted a fresh presentation.

## Verification performed

| Check | Result |
|---|---|
| Python source compilation | Passed |
| Integrated packet → flow → three-model → behavioral smoke test | Passed |
| Synthetic smoke-test packet accounting | 53 / 53 packets assigned |
| CIC feature validation | 68 features; zero NaN and infinite cells |
| IPv6 model-scope test | IPv6 flow retained; no ML inference |
| Offline demo PCAP | 57 IP packets → 41 flows |
| Offline demo behavioral result | 35 REVIEW + 6 BENIGN |
| Offline demo packet accounting | 57 / 57 packets assigned |
| Existing live-flow CSV regression | 41 flows; previous decisions reproduced exactly |
| SHAP output check | Original feature values displayed in original units |
| SQLite persistence check | 35 demo incidents saved with explanations and behavioral reasons |

The local verification runtime used scikit-learn 1.8.0 and XGBoost 3.1.3, while the supplied model artifacts were saved with scikit-learn 1.9.1 and XGBoost 3.4.1. The models loaded and the checks above passed, but that runtime emitted model-version compatibility warnings. Use the exact versions pinned in `requirements.txt` for the final Windows demonstration.

## Remaining limitations

- The supplied models were trained on CIC-IDS2017 IPv4 TCP/UDP flows. IPv6 and other protocols are tracked but not scored.
- The evaluation report uses a preliminary stratified random split, not a temporal holdout or a live-network benchmark.
- `ATTACK`, `REVIEW` and `ANOMALY_REVIEW` are model/triage outcomes. They do not independently prove compromise.
- Live packet capture on Windows requires Npcap and appropriate adapter permissions.
- NetGuard is an educational prototype. It does not decrypt traffic, store application payloads, block hosts or replace a production IDS.

## First run after extracting the clean ZIP

Extract to a **new folder** if possible. If you reuse an existing project folder, back up and rename its old `data/netguard_incidents.db` before launching the updated app. The clean ZIP intentionally excludes that historical database; the application will create a fresh one during the next capture analysis.
