"""
Central configuration for the Wireless Intrusion Detection System (WIDS) framework.

Reads database and runtime settings from environment variables (and optionally
from a local `config.env` file if present) so credentials are never hardcoded.
"""

from __future__ import annotations

import os
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
DATASETS_DIR = DATA_DIR / "datasets"
SYNTHETIC_DATA_DIR = DATA_DIR / "synthetic"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"
DATABASE_DIR = BASE_DIR / "database"
CHARTS_DIR = BASE_DIR / "dashboard" / "static" / "charts"


def _load_env_file(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from a local env file without overwriting os.environ."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


# Load optional local config.env or .env if the user created one
_load_env_file(BASE_DIR / "config.env")
_load_env_file(BASE_DIR / ".env")

# Supported Wi-Fi channels for multi-channel offline PCAP and synthetic monitoring
SUPPORTED_24GHZ_CHANNELS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
SUPPORTED_5GHZ_CHANNELS = [36, 40, 44, 48, 149, 153, 157, 161, 165]
ALL_SUPPORTED_CHANNELS = SUPPORTED_24GHZ_CHANNELS + SUPPORTED_5GHZ_CHANNELS

# Authorized protected Wi-Fi network baseline (for demo & safe simulation)
# Real deployments should populate this from verified site-survey inventory.
AUTHORIZED_APS = {
    "00:11:22:33:44:01": {
        "ssid": "CampusNet-Secure",
        "expected_channel": 6,
        "security": "WPA2-PSK",
    },
    "00:11:22:33:44:02": {
        "ssid": "CampusNet-Secure",
        "expected_channel": 36,
        "security": "WPA2-Enterprise",
    },
    "00:11:22:33:44:03": {
        "ssid": "LabWiFi-Protected",
        "expected_channel": 11,
        "security": "WPA3-SAE",
    },
}

# Reproducibility & dataset paths
RANDOM_SEED = int(os.environ.get("WIDS_RANDOM_SEED", "42"))
DEFAULT_SYNTHETIC_CSV = SYNTHETIC_DATA_DIR / "synthetic_wids_dataset.csv"
DEFAULT_SYNTHETIC_PCAP = RAW_DATA_DIR / "synthetic_multichannel_traffic.pcap"
DEFAULT_PROCESSED_CSV = PROCESSED_DATA_DIR / "processed_wids_dataset.csv"
DEFAULT_MODEL_PATH = MODELS_DIR / "random_forest_wids.joblib"
DEFAULT_SCALER_PATH = MODELS_DIR / "feature_scaler.joblib"
DEFAULT_EVALUATION_PATH = REPORTS_DIR / "model_evaluation.json"

# Signature-based detection thresholds (configurable)
SIGNATURE_THRESHOLDS = {
    "deauth_burst_count": int(os.environ.get("SIG_DEAUTH_BURST_COUNT", "10")),
    "disassoc_burst_count": int(os.environ.get("SIG_DISASSOC_BURST_COUNT", "8")),
    "arp_gratuitous_burst": int(os.environ.get("SIG_ARP_BURST_COUNT", "6")),
    "rssi_anomaly_delta_dbm": float(os.environ.get("SIG_RSSI_DELTA_DBM", "18.0")),
    "channel_switch_min_channels": int(os.environ.get("SIG_CHANNEL_SWITCH_MIN", "2")),
    "beacon_interval_min_tu": int(os.environ.get("SIG_BEACON_MIN_TU", "40")),
    "beacon_interval_max_tu": int(os.environ.get("SIG_BEACON_MAX_TU", "200")),
}

# Machine Learning Engine settings
ML_TEST_SIZE = float(os.environ.get("WIDS_TEST_SIZE", "0.2"))
ML_N_ESTIMATORS = int(os.environ.get("WIDS_RF_TREES", "100"))
ML_MAX_DEPTH = int(os.environ.get("WIDS_RF_MAX_DEPTH", "12"))
ML_SUSPICIOUS_PROB_THRESHOLD = float(os.environ.get("WIDS_RF_THRESHOLD", "0.50"))

# Database configuration (MySQL primary, SQLite fallback)
DB_BACKEND = os.environ.get("WIDS_DB_BACKEND", "auto").lower()  # auto | mysql | sqlite
MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "127.0.0.1"),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DATABASE", "wids_db"),
}
SQLITE_DB_PATH = Path(
    os.environ.get("SQLITE_DB_PATH", str(DATABASE_DIR / "wids_local.db"))
)

# Flask Dashboard configuration
FLASK_HOST = os.environ.get("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("FLASK_PORT", "5000"))
FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
