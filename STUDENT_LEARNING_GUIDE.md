# Student Learning Guide: WIDS Multi-Channel MITM Framework

Welcome! This guide explains every networking, cybersecurity, machine learning, and web-engineering concept used in your mini-project, mapped directly to the Python code in `wids_mitm_framework/`.

---

## 1. Wireless Networking & Protected Wi-Fi Basics (IEEE 802.11)

- **SSID (Service Set Identifier)**: The human-readable Wi-Fi network name (e.g., `CampusNet-Secure`).
- **BSSID (Basic Service Set Identifier)**: The hardware MAC address of a specific Access Point (AP) radio (e.g., `00:11:22:33:44:01`). One SSID can have multiple legitimate BSSIDs across different floors or bands (2.4 GHz and 5 GHz).
- **802.11 Frame Types**:
  - **Management Frames (`type=0`)**: Beacons, Probe Requests/Responses, Authentication, Association, Deauthentication, Disassociation. Even on WPA2/WPA3 networks, management headers are often unencrypted unless **802.11w (Protected Management Frames)** is enforced.
  - **Control Frames (`type=1`)**: RTS, CTS, ACK (coordinate medium access).
  - **Data Frames (`type=2`)**: Carry user traffic. On protected Wi-Fi (`FCfield` `Protected` bit = 1), payloads are encrypted with CCMP/AES, so a passive WIDS inspects **metadata** (MACs, channels, RSSI, frame rates) rather than decrypted user content.
- **Channels & Frequencies**:
  - **2.4 GHz band**: Channels 1–13 (e.g., Channel 6 = 2437 MHz, Channel 11 = 2462 MHz).
  - **5 GHz band**: Channels 36, 40, 44, 48, 149, etc. (e.g., Channel 36 = 5180 MHz).

---

## 2. Multi-Channel Man-in-the-Middle (MITM) Concepts

In a **Multi-Channel MITM** scenario against a protected Wi-Fi network:
1. An attacker may forge **Deauthentication / Disassociation** bursts to disconnect a client from the legitimate AP.
2. An **Evil Twin AP** or multi-channel relay may broadcast the same SSID on another channel (e.g., Channel 11 instead of Channel 6) with stronger signal (`RSSI`) or altered beacon intervals.
3. Once traffic is bridged or redirected, **ARP spoofing** patterns may appear as high-rate gratuitous ARP frames.

**Important Security Distinction**: A single anomaly (like a few deauth frames or an unknown MAC) is a **suspicious indicator**, not automatic proof of a confirmed MITM attack. Our framework reports indicators with severity and confidence so an analyst can verify them.

---

## 3. Multi-Channel Monitoring & Windows 11 Hardware Reality

- A single Wi-Fi radio can only listen to **one channel at a time**. Watching multiple channels simultaneously requires either multiple radios or **channel hopping** (cycling across channels).
- On **Windows 11**, built-in consumer Wi-Fi drivers (such as Intel Native Wi-Fi drivers) generally do not expose raw 802.11 monitor mode without specialized adapters/drivers and `Npcap`.
- Therefore, `src/data_collection.py` uses **Scapy** to parse offline `.pcap` files containing `RadioTap` frequency/channel metadata across multiple channels, plus a reproducible synthetic dataset for safe classroom demonstration.

---

## 4. Module-by-Module Deep Dive & Viva Q&A

### Module 1: Data Collection & Traffic Capture (`src/data_collection.py`)
- **What it does**: Reads labelled CSV datasets and offline `.pcap` files using Scapy (`rdpcap`), converts frequency MHz to Wi-Fi channels, extracts 802.11 headers safely, and generates synthetic CSV/PCAP test fixtures.
- **Key Functions**: `load_pcap_file()`, `extract_packet_features()`, `load_csv_dataset()`, `generate_synthetic_dataset()`, `generate_synthetic_pcap()`, `check_live_capture_support()`.
- **Viva Q&A**:
  - *Q: How do you convert 2437 MHz to a Wi-Fi channel?*
    A: Using `(2437 - 2407) // 5 = 6` for 2.4 GHz and `(freq - 5000) // 5` for 5 GHz.
  - *Q: Why not capture live Wi-Fi packets on your laptop?*
    A: Standard Windows Native Wi-Fi drivers and missing Npcap do not support raw 802.11 monitor mode; offline PCAPs and synthetic datasets allow safe, repeatable testing without touching real networks.

### Module 2: Traffic Preprocessing (`src/preprocessing.py`)
- **What it does**: Normalizes MAC addresses, cleans missing values, removes exact duplicates, computes sliding-window counts (`deauth_count_window`, `arp_count_window`, `channel_switch_count`, `rssi_delta`) when missing from raw PCAPs, and builds a scikit-learn `ColumnTransformer` (`SimpleImputer` + `StandardScaler` + `OneHotEncoder`).
- **Why leakage prevention matters**: If you fit `StandardScaler` or median imputation on the entire dataset before `train_test_split`, test-set statistics leak into training! `prepare_train_test_splits()` splits first (`80/20` stratified) and fits the preprocessor **only** on `X_train`.
- **Viva Q&A**:
  - *Q: Why use `OneHotEncoder(handle_unknown="ignore")`?*
    A: So unseen frame subtypes in test or PCAP data never crash the model at inference time.

### Module 3: Node Categorization (`src/node_categorization.py`)
- **What it does**: Groups packets by `source_mac` and categorizes each node into `Access Point (AP)`, `Client`, or `Suspected/Rogue`.
- **Key Rule**: An unknown MAC is **never** labeled `Suspected/Rogue` just because it is unknown; it must show observable anomaly evidence (e.g., broadcasting a protected SSID from an unlisted BSSID, channel mismatch, or deauth/ARP floods).
- **Viva Q&A**:
  - *Q: What are the limitations of MAC-based categorization?*
    A: Modern devices use MAC randomization, and attackers can spoof MAC addresses.

### Module 4: Machine Learning Engine (`src/ml_engine.py`)
- **What it does**: Trains a `RandomForestClassifier` (an ensemble of decision trees voting together) inside a scikit-learn `Pipeline` with the preprocessing transformer, saves it with `joblib`, and computes Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and Feature Importances.
- **Why Random Forest**: Handles mixed numerical and one-hot categorical packet features well, resists overfitting better than a single decision tree, and exposes feature importances for explainability.
- **Viva Q&A**:
  - *Q: Why evaluate Accuracy AND Precision/Recall/F1?*
    A: In intrusion detection, class imbalance can make accuracy misleading; Recall measures how many suspicious packets we catch, while Precision measures how few false alarms we raise.

### Module 5: Signature Detection & Hybrid Classification (`src/signature_detector.py`, `src/detection_classifier.py`)
- **What it does**: Keeps signature detection **separate** from ML:
  - `signature_detector.py` applies 6 documented threshold rules (`SIG-01` through `SIG-06`).
  - `detection_classifier.py` combines the signature verdict and Random Forest prediction into a final classification (`Normal` vs `Suspicious`), detection method (`Hybrid`, `Signature-Based`, or `Random Forest ML`), confidence score, severity, and alert records.
- **Viva Q&A**:
  - *Q: Why combine Signatures and Machine Learning?*
    A: Signatures catch known explicit patterns (like an Evil Twin SSID conflict) immediately with clear rules, while Random Forest captures multi-feature statistical anomalies that may not hit a single fixed threshold.

### Module 6: Database & Flask Monitoring Dashboard (`src/database.py`, `src/visualization.py`, `dashboard/app.py`)
- **What it does**: Stores traffic records, alerts, wireless nodes, and model metrics in **MySQL** (configured via environment variables) with automatic **SQLite** fallback, generates dark-themed Matplotlib/Seaborn PNG charts, and serves a 6-page Flask web UI (`/`, `/traffic`, `/alerts`, `/nodes`, `/model`, `/about`).
- **Viva Q&A**:
  - *Q: How do you avoid hardcoding database passwords?*
    A: `config/settings.py` reads `MYSQL_USER`, `MYSQL_PASSWORD`, etc. from environment variables or a gitignored `config.env` file, and `WIDSStorage` falls back cleanly to SQLite if MySQL credentials are unavailable.
