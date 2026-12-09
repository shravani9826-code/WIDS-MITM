# A Signature-Based Wireless Intrusion Detection System Framework for Multi-Channel Man-in-the-Middle Attacks Against Protected Wi-Fi Networks

## 1. Project Introduction

This college mini-project implements a modular **Wireless Intrusion Detection System (WIDS)** framework designed to detect suspicious Man-in-the-Middle (MITM) indicators across multi-channel protected Wi-Fi traffic. It combines **rule-based signature detection** with a **Random Forest machine learning classifier**, persists events to **MySQL** (with automatic **SQLite** fallback), and visualizes alerts, nodes, and channel statistics in a **Flask** monitoring dashboard.

---

## 2. Problem Statement

Protected Wi-Fi networks (WPA2/WPA3) encrypt data payloads, yet 802.11 management headers and channel metadata remain observable. Attackers can exploit unprotected management interactions or multi-channel setups using deauthentication floods, Evil Twin Access Points, channel-switching relays, and ARP spoofing. Traditional single-channel or payload-only tools miss cross-channel anomalies, while pure heuristics struggle with multi-feature traffic patterns.

---

## 3. Objectives

- Collect and parse multi-channel wireless traffic from labelled CSV datasets and offline `.pcap` captures using **Scapy**.
- Preprocess packet metadata cleanly using **Pandas** and **NumPy** while preventing train/test data leakage.
- Categorize observed wireless nodes into `Access Point (AP)`, `Client`, and `Suspected/Rogue` without falsely flagging unknown nodes as malicious.
- Train and evaluate a **Random Forest Classifier** (`Scikit-learn`) on labelled normal vs. suspicious traffic.
- Implement **signature-based detection** and **Random Forest classification** as **separate modules**, then combine them in a hybrid detection module that distinguishes suspicious indicators from confirmed attacks.
- Store traffic, alerts, nodes, and model metrics in **MySQL** (or automatic **SQLite** fallback) and visualize them in a **Flask + Matplotlib/Seaborn** web dashboard.

---

## 4. System Architecture

```text
[1. Data Collection (Scapy / CSV)]
               |
               v
[2. Traffic Preprocessing (Pandas / NumPy / ColumnTransformer)]
               |
               +------------------------------+
               |                              |
               v                              v
[3. Node Categorization]      [4. Random Forest ML Engine]
  (AP / Client / Rogue)                       |
               |                              |
               |     [5A. Signature Detector] |
               |               |              |
               |               v              v
               +-----> [5B. Hybrid Detection & Classification]
                               |
                               v
                       [MySQL / SQLite DB]
                               |
                               v
               [6. Flask Monitoring Dashboard & Charts]
```

---

## 5. Hardware & Software Requirements

### Hardware Requirements
- Windows 11 laptop/PC (tested on `Python 3.11.9`, 64-bit)
- 4 GB+ RAM, 1 GB free disk space
- **Optional (for future live capture only)**: External USB Wi-Fi adapter and drivers explicitly supporting 802.11 monitor mode and Npcap. *(Standard built-in Intel Windows Native Wi-Fi drivers—such as `Intel(R) Dual Band Wireless-AC 8265` inspected on this machine—do not provide native raw 802.11 monitor mode.)*

### Software Requirements
- Python `3.11.9` (or Python `3.10+` / `3.12`)
- Libraries in [requirements.txt](file:///C:/Users/rahul/SmartExamAI/SmartExamAI/wids_mitm_framework/requirements.txt): `scikit-learn`, `pandas`, `numpy`, `flask`, `mysql-connector-python`, `matplotlib`, `seaborn`, `scapy`, `jupyter`, `joblib`, `pytest`
- MySQL Server 8.0 (optional; SQLite fallback activates automatically if MySQL credentials are not configured)

---

## 6. Installation Instructions (Windows 11)

1. **Open PowerShell** inside `wids_mitm_framework`:
   ```powershell
   cd C:\Users\rahul\SmartExamAI\SmartExamAI\wids_mitm_framework
   ```
2. **Create and activate the virtual environment** (if not already created):
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```

---

## 7. Folder Structure

```text
wids_mitm_framework/
├── config/
│   └── settings.py                 # Paths, channels, authorized APs, thresholds, DB env config
├── data/
│   ├── raw/                        # Safe synthetic & authorized offline .pcap files
│   ├── processed/                  # Cleaned traffic feature CSVs
│   ├── datasets/                   # External labelled CSV datasets (user-provided)
│   └── synthetic/                  # Reproducible synthetic labelled dataset
├── database/
│   └── schema.sql                  # MySQL 8.0 DDL schema
├── src/
│   ├── data_collection.py          # Module 1: CSV/PCAP loading + safe synthetic fixtures
│   ├── preprocessing.py            # Module 2: Cleaning, window features, leak-free splits
│   ├── node_categorization.py      # Module 3: AP / Client / Suspected-Rogue categorization
│   ├── ml_engine.py                # Module 4: Random Forest training, evaluation, inference
│   ├── signature_detector.py       # Module 5A: Standalone rule-based MITM signatures
│   ├── detection_classifier.py     # Module 5B: Hybrid Signature + RF classification
│   ├── database.py                 # MySQL + automatic SQLite fallback persistence
│   ├── visualization.py            # Matplotlib & Seaborn chart generation
│   └── pipeline.py                 # End-to-end orchestrator
├── dashboard/
│   ├── app.py                      # Module 6: Flask web application
│   ├── templates/                  # base, index, traffic, alerts, nodes, model, about
│   └── static/                     # CSS, JS, generated PNG charts
├── notebooks/
│   └── dataset_analysis.ipynb      # Interactive Jupyter EDA & model evaluation
├── scripts/
│   ├── generate_dataset.py
│   ├── train_model.py
│   └── run_demo.py
├── tests/                          # Pytest unit & integration tests
├── models/                         # Saved Random Forest joblib pipeline
├── reports/                        # Saved JSON metrics & report template
├── config.env.example
├── main.py
├── requirements.txt
├── STUDENT_LEARNING_GUIDE.md
└── README.md
```

---

## 8. Dataset Description & External Dataset Import

Because no real captured wireless MITM dataset was present, `src/data_collection.py` generates a **reproducible synthetic labelled dataset** (`seed=42`, 1500 rows) stored at `data/synthetic/synthetic_wids_dataset.csv` and a multi-channel `.pcap` at `data/raw/synthetic_multichannel_traffic.pcap`.

- **Synthetic classes**:
  - `normal` (`label=0`, 900 rows): Protected `QoS Data`/`Data` frames, legitimate `Beacon`/`Probe Response` frames, and client `Probe Request`s across channels `1, 2, 3, 6, 11, 36, 40`.
  - `deauth_flood` (`label=1`, 150 rows): Elevated `Deauthentication`/`Disassociation` bursts.
  - `evil_twin_ap` (`label=1`, 150 rows): Unlisted BSSIDs broadcasting authorized SSIDs on conflicting channels with abnormal beacon intervals/RSSI.
  - `channel_switch_mitm` (`label=1`, 150 rows): Multi-channel switching anomalies involving protected AP BSSIDs.
  - `arp_spoof_indicator` (`label=1`, 150 rows): Elevated ARP burst windows.
- **Important**: Synthetic data is explicitly tagged (`data_source="synthetic_csv"`, `is_synthetic=True`) and is **never** presented as real captured attacks.
- **Importing an External CSV Dataset**: Place your CSV in `data/datasets/` and call `load_csv_dataset(path, column_mapping=..., data_source_label="external_csv")` or run:
  ```powershell
  .\venv\Scripts\python.exe scripts\train_model.py --dataset data\datasets\your_dataset.csv --external
  ```

---

## 9. Explanation of the Six Modules

1. **Data Collection & Traffic Capture (`src/data_collection.py`)**: Extracts `timestamp`, `source_mac`, `destination_mac`, `bssid`, `ssid`, `frame_type`, `frame_subtype`, `channel`, `frequency_mhz`, `signal_dbm`, `packet_size`, `is_protected`, and `beacon_interval` from CSVs or offline `.pcap` files via Scapy.
2. **Traffic Preprocessing (`src/preprocessing.py`)**: Normalizes MACs, deduplicates identical packet rows, derives window statistics if absent, and applies `StandardScaler` + `OneHotEncoder` inside `ColumnTransformer` strictly on the training split.
3. **Node Categorization (`src/node_categorization.py`)**: Categorizes MACs into `Access Point (AP)`, `Client`, or `Suspected/Rogue` using observable anomalies while never treating an unknown MAC as malicious by default.
4. **Machine Learning Engine (`src/ml_engine.py`)**: Trains a `RandomForestClassifier` (100 trees, `max_depth=12`, `class_weight="balanced"`), saves it via `joblib`, and outputs Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and Feature Importances.
5. **Detection & Classification (`src/signature_detector.py`, `src/detection_classifier.py`)**: Evaluates 6 documented signatures (`SIG-01` to `SIG-06`) independently of Random Forest, then fuses both signals into `Normal` vs `Suspicious` with method, confidence, severity, and status (`Suspected Indicator`).
6. **Incident Response & Monitoring Dashboard (`src/database.py`, `dashboard/app.py`, `src/visualization.py`)**: Stores results in MySQL/SQLite and renders 6 Flask pages (`/`, `/traffic`, `/alerts`, `/nodes`, `/model`, `/about`) with Matplotlib/Seaborn PNG charts.

---

## 10. Commands to Execute the Project

Run from `wids_mitm_framework/` using the virtual environment:

1. **Generate synthetic dataset & PCAP**:
   ```powershell
   .\venv\Scripts\python.exe main.py generate --samples 1500
   ```
2. **Preprocess & train the Random Forest model**:
   ```powershell
   .\venv\Scripts\python.exe main.py train
   ```
3. **Run full detection pipeline (CSV or PCAP)**:
   ```powershell
   .\venv\Scripts\python.exe main.py detect --source csv --max-rows 300
   .\venv\Scripts\python.exe main.py detect --source pcap
   ```
4. **Start the Flask Monitoring Dashboard**:
   ```powershell
   .\venv\Scripts\python.exe main.py dashboard
   ```
   Then open **http://127.0.0.1:5000** in your browser.
5. **Run all tests**:
   ```powershell
   .\venv\Scripts\python.exe -m pytest -v
   ```
6. **Open the Jupyter Notebook** (optional):
   ```powershell
   .\venv\Scripts\jupyter.exe notebook notebooks\dataset_analysis.ipynb
   ```

---

## 11. Database Configuration (MySQL + SQLite Fallback)

- Copy `config.env.example` to `config.env` (never commit `config.env`!).
- Set your local MySQL 8.0 credentials (`MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE=wids_db`).
- Optional manual SQL initialization:
  ```powershell
  mysql -u root -p < database\schema.sql
  ```
- If MySQL credentials are missing or the server is unreachable, `WIDSStorage` automatically falls back to `database/wids_local.db` (SQLite) and displays the active database backend clearly in the dashboard top banner.

---

## 12. Testing & Verified Results

- Executed `.\venv\Scripts\python.exe -m pytest -v`: **12 passed in 13.79s** across `test_collection.py`, `test_preprocessing.py`, `test_nodes.py`, `test_ml.py`, `test_signatures.py`, `test_detection.py`, and `test_pipeline.py`.
- Executed `main.py detect --source csv --max-rows 300` (using SQLite fallback): processed **300** packets (**170** Normal, **130** Suspicious), generated **130** alerts, categorized **21** nodes (**4** Suspected/Rogue, **2** APs, **15** Clients), and rendered all 4 PNG charts.

---

## 13. Limitations & Future Enhancements

### Current Limitations
- **No live 802.11 monitor mode on default Windows 11 hardware**: Built-in Windows Native Wi-Fi drivers and missing Npcap prevent raw multi-channel live capture; safe offline PCAPs and synthetic datasets are used instead.
- **Single-radio multi-channel constraint**: A single Wi-Fi radio can monitor only one channel at a time without channel hopping or multiple radios.
- **Synthetic dataset evaluation**: High test-split metrics on synthetic data reflect controlled simulation patterns, not real-world Wi-Fi attack accuracy.
- **MAC spoofing & randomization**: Node categorization based on MAC addresses can be affected by randomized client MACs or spoofed frames.

### Future Enhancements
- Evaluate and retrain on a real-world public Wi-Fi intrusion benchmark (such as AWID3) once imported into `data/datasets/`.
- Add multi-radio Linux/Raspberry Pi sensor nodes forwarding captured 802.11 metadata over TLS to the central MySQL + Flask dashboard.
- Integrate 802.11w Protected Management Frame (PMF) verification and automated email/webhook alerting.
