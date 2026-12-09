# Project Report Template: Multi-Channel WIDS Framework

## 1. Abstract

Protected IEEE 802.11 Wi-Fi networks rely on WPA2/WPA3 encryption to secure user payloads, yet attackers can still target unencrypted management frames and multi-channel topologies to stage Man-in-the-Middle (MITM) attacks such as deauthentication floods, Evil Twin Access Points, channel-switching relays, and ARP spoofing. This project presents a modular **Signature-Based Wireless Intrusion Detection System (WIDS) Framework** enhanced with a **Random Forest** machine learning classifier. Following a six-module architecture—Data Collection, Traffic Preprocessing, Node Categorization, Machine Learning Engine, Hybrid Detection & Classification, and a Flask/MySQL Monitoring Dashboard—the system processes multi-channel wireless metadata from offline `.pcap` files and labelled datasets. Signature rules and Random Forest classification operate as independent components combined into confidence-scored security indicators, enabling transparent, reproducible academic demonstration without attacking live networks.

---

## 2. System Architecture Explanation

1. **Data Collection & Traffic Capture (`src/data_collection.py`)**: Ingests labelled CSV datasets and offline `.pcap` captures via Scapy, converting `RadioTap` center frequencies to Wi-Fi channel numbers.
2. **Traffic Preprocessing (`src/preprocessing.py`)**: Normalizes MAC addresses, removes duplicate rows, derives sliding-window traffic counts when missing, and fits `StandardScaler` + `OneHotEncoder` strictly on training splits to prevent data leakage.
3. **Node Categorization (`src/node_categorization.py`)**: Groups observed MACs into `Access Point (AP)`, `Client`, and `Suspected/Rogue` using configurable rules while ensuring unknown MACs are not automatically marked malicious.
4. **Machine Learning Engine (`src/ml_engine.py`)**: Trains a `RandomForestClassifier` (`n_estimators=100`, `max_depth=12`, `class_weight="balanced"`) inside a scikit-learn `Pipeline`.
5. **Detection & Classification (`src/signature_detector.py`, `src/detection_classifier.py`)**: Applies 6 documented signature rules separately from Random Forest predictions, then fuses outputs into `Normal` or `Suspicious` indicators with severity and confidence.
6. **Incident Response & Monitoring Dashboard (`src/database.py`, `dashboard/app.py`, `src/visualization.py`)**: Stores records in MySQL (with automatic SQLite fallback) and displays real-time analytics and Matplotlib/Seaborn charts.

---

## 3. Algorithms Used

### A. Signature-Based Detection Rules
Deterministic rule evaluation checks observable packet and window thresholds:
- `SIG-01_DEAUTH_FLOOD`: `deauth_count_window >= 10` (or disassociation >= 8)
- `SIG-02_EVIL_TWIN_SSID_CONFLICT`: Unlisted BSSID broadcasting an authorized SSID
- `SIG-03_AP_CHANNEL_ANOMALY`: Authorized BSSID transmitting on an unexpected channel or switching across `>= 2` channels
- `SIG-04_BEACON_INTERVAL_ANOMALY`: Beacon interval outside `[40, 200]` TU
- `SIG-05_RSSI_JUMP_ANOMALY`: `rssi_delta >= 18.0` dBm on management/ARP frames
- `SIG-06_ARP_SPOOF_INDICATOR`: `arp_count_window >= 6`

### B. Random Forest Classifier
An ensemble of 100 decision trees trained via bootstrap aggregation (bagging) on one-hot encoded frame types/subtypes and standardized numerical wireless features (`channel`, `frequency_mhz`, `signal_dbm`, `packet_size`, `is_protected`, `beacon_interval`, `deauth_count_window`, `arp_count_window`, `channel_switch_count`, `rssi_delta`). Predictions use majority/probability averaging across trees.

---

## 4. Results and Evaluation Template

### 4.1 Observed Synthetic Dataset Evaluation (20% Held-Out Split, `seed=42`)
> **Note:** Measured on `synthetic_wids_dataset.csv` (1200 train / 300 test). Synthetic performance verifies code correctness and pipeline integrity and must not be claimed as real-world accuracy.

| Metric | Observed Synthetic Value | Real-World Benchmark (To Be Measured on External Dataset) |
|---|---|---|
| Dataset Source | `synthetic_wids_dataset.csv` | *Insert external dataset name (e.g., AWID3)* |
| Accuracy | `1.0000` | *Pending external evaluation* |
| Precision | `1.0000` | *Pending external evaluation* |
| Recall | `1.0000` | *Pending external evaluation* |
| F1-Score | `1.0000` | *Pending external evaluation* |
| Confusion Matrix | `[[180, 0], [0, 120]]` | *Pending external evaluation* |

### 4.2 End-to-End Demo Pipeline Output (300 Synthetic Packets)
- **Normal Packets**: `170`
- **Suspicious Packets / Alerts**: `130`
- **Observed Nodes**: `21` (`2` Access Points, `15` Clients, `4` Suspected/Rogue)
- **Automated Test Suite**: `12 passed` via `pytest -v`

---

## 5. Future Scope & Conclusion

### Future Scope
- Retraining and benchmarking against real-world captured datasets such as AWID3.
- Deploying dedicated monitor-mode Linux sensors across multiple 2.4 GHz / 5 GHz channels simultaneously.
- Adding automated containment/SIEM integration (syslog/webhook notifications).

### Conclusion
The implemented framework successfully demonstrates a complete, modular, and testable WIDS pipeline for multi-channel MITM indicator detection against protected Wi-Fi networks, combining transparent signature rules with Random Forest anomaly scoring in an accessible Flask and MySQL/SQLite web dashboard.
