"""
Module 2: Traffic Preprocessing (`src/preprocessing.py`)

Responsibilities:
- Clean collected wireless traffic records (CSV or Scapy PCAP DataFrames).
- Normalize MAC addresses, string fields, and data types.
- Remove exact duplicate packet records while preserving legitimate traffic bursts.
- Compute observable sliding-window wireless features when raw PCAP inputs lack them.
- Build leak-free train/test splits with scikit-learn ColumnTransformer
  (imputation + scaling + one-hot encoding fit strictly on training data).
- Save cleaned/processed datasets to `data/processed/`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from config.settings import AUTHORIZED_APS, DEFAULT_PROCESSED_CSV, ML_TEST_SIZE, RANDOM_SEED
from src.data_collection import channel_to_frequency

CATEGORICAL_FEATURES = ["frame_type", "frame_subtype"]
NUMERICAL_FEATURES = [
    "channel",
    "frequency_mhz",
    "signal_dbm",
    "packet_size",
    "is_protected",
    "beacon_interval",
    "deauth_count_window",
    "arp_count_window",
    "channel_switch_count",
    "rssi_delta",
]
MODEL_FEATURE_COLUMNS = CATEGORICAL_FEATURES + NUMERICAL_FEATURES


def _normalize_mac_series(series: pd.Series) -> pd.Series:
    return (
        series.fillna("00:00:00:00:00:00")
        .astype(str)
        .str.strip()
        .str.lower()
        .replace({"": "00:00:00:00:00:00", "nan": "00:00:00:00:00:00", "none": "00:00:00:00:00:00"})
    )


def compute_window_features(df: pd.DataFrame, window_packets: int = 25) -> pd.DataFrame:
    """
    Derive observable traffic-window statistics from raw packet fields when not already present.

    Note: Uses only observable packet metadata (never target labels) to prevent leakage.
    """
    out = df.copy()

    if "deauth_count_window" not in out.columns:
        is_deauth = out["frame_subtype"].isin(["Deauthentication", "Disassociation"]).astype(int)
        # Count per source_mac within a rolling packet window
        out["deauth_count_window"] = (
            is_deauth.groupby(out["source_mac"])
            .rolling(window=window_packets, min_periods=1)
            .sum()
            .reset_index(level=0, drop=True)
            .astype(int)
        )

    if "arp_count_window" not in out.columns:
        is_arp = (out["frame_subtype"] == "ARP").astype(int)
        out["arp_count_window"] = (
            is_arp.groupby(out["source_mac"])
            .rolling(window=window_packets, min_periods=1)
            .sum()
            .reset_index(level=0, drop=True)
            .astype(int)
        )

    if "channel_switch_count" not in out.columns:
        bssid_channels = out.groupby("bssid")["channel"].transform("nunique").fillna(1).astype(int)
        out["channel_switch_count"] = np.where(
            out["bssid"] == "00:00:00:00:00:00",
            1,
            bssid_channels,
        )

    if "rssi_delta" not in out.columns:
        # Compare observed RSSI against the median RSSI for each BSSID (or AP baseline)
        bssid_median = out.groupby("bssid")["signal_dbm"].transform("median")
        out["rssi_delta"] = (out["signal_dbm"] - bssid_median).abs().fillna(0.0).round(2)

    return out


def clean_traffic_dataframe(
    df: pd.DataFrame,
    drop_duplicates: bool = True,
) -> pd.DataFrame:
    """
    Clean raw traffic DataFrame, handle basic structural missing values, and add window features.

    Numerical imputation for ML is intentionally deferred to `build_preprocessor` so that
    statistics are learned only on the training split (no train/test leakage).
    """
    if df.empty:
        return df.copy()

    cleaned = df.copy()

    for mac_col in ("source_mac", "destination_mac", "bssid"):
        if mac_col in cleaned.columns:
            cleaned[mac_col] = _normalize_mac_series(cleaned[mac_col])
        else:
            cleaned[mac_col] = "00:00:00:00:00:00"

    cleaned["ssid"] = cleaned.get("ssid", pd.Series("", index=cleaned.index)).fillna("").astype(str).str.strip()
    cleaned["frame_type"] = (
        cleaned.get("frame_type", pd.Series("Unknown", index=cleaned.index))
        .fillna("Unknown")
        .astype(str)
        .str.strip()
        .replace({"": "Unknown"})
    )
    cleaned["frame_subtype"] = (
        cleaned.get("frame_subtype", pd.Series("Unknown", index=cleaned.index))
        .fillna("Unknown")
        .astype(str)
        .str.strip()
        .replace({"": "Unknown"})
    )

    if "timestamp" not in cleaned.columns:
        cleaned["timestamp"] = ""
    else:
        cleaned["timestamp"] = cleaned["timestamp"].fillna("").astype(str).str.strip()

    cleaned["channel"] = pd.to_numeric(cleaned.get("channel", 0), errors="coerce").fillna(0).astype(int)
    if "frequency_mhz" in cleaned.columns:
        cleaned["frequency_mhz"] = pd.to_numeric(cleaned["frequency_mhz"], errors="coerce").fillna(0).astype(int)
    else:
        cleaned["frequency_mhz"] = cleaned["channel"].apply(channel_to_frequency).astype(int)

    # Fill frequency from channel when frequency is missing/zero
    missing_freq_mask = (cleaned["frequency_mhz"] == 0) & (cleaned["channel"] > 0)
    cleaned.loc[missing_freq_mask, "frequency_mhz"] = cleaned.loc[missing_freq_mask, "channel"].apply(
        channel_to_frequency
    )

    cleaned["packet_size"] = pd.to_numeric(cleaned.get("packet_size", 0), errors="coerce").fillna(0).clip(lower=0).astype(int)
    cleaned["is_protected"] = pd.to_numeric(cleaned.get("is_protected", 0), errors="coerce").fillna(0).astype(int)
    cleaned["signal_dbm"] = pd.to_numeric(cleaned.get("signal_dbm", np.nan), errors="coerce")
    cleaned["beacon_interval"] = pd.to_numeric(cleaned.get("beacon_interval", np.nan), errors="coerce")

    # Non-beacon frames naturally have no beacon interval; set 0.0 so tree/linear models distinguish N/A cleanly
    non_beacon = cleaned["frame_subtype"] != "Beacon"
    cleaned.loc[non_beacon & cleaned["beacon_interval"].isna(), "beacon_interval"] = 0.0

    # Derive observable window features if not already present (e.g., from raw PCAPs)
    cleaned = compute_window_features(cleaned)

    for col in ("deauth_count_window", "arp_count_window", "channel_switch_count"):
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce").fillna(0).astype(int)
    cleaned["rssi_delta"] = pd.to_numeric(cleaned["rssi_delta"], errors="coerce").fillna(0.0).astype(float)

    if drop_duplicates:
        dedup_cols = [
            "timestamp",
            "source_mac",
            "destination_mac",
            "bssid",
            "frame_subtype",
            "channel",
            "packet_size",
        ]
        cleaned = cleaned.drop_duplicates(subset=dedup_cols).reset_index(drop=True)

    # Add an observable flag indicating whether BSSID matches known authorized AP inventory
    cleaned["is_authorized_bssid"] = cleaned["bssid"].isin(AUTHORIZED_APS).astype(int)
    return cleaned


def build_preprocessor() -> ColumnTransformer:
    """
    Create an unfitted scikit-learn ColumnTransformer for wireless traffic features.

    Fits median imputation + StandardScaler on numerical columns and OneHotEncoder on
    categorical columns strictly when `.fit()` is called on training data.
    """
    num_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    cat_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", num_pipeline, NUMERICAL_FEATURES),
            ("cat", cat_pipeline, CATEGORICAL_FEATURES),
        ],
        remainder="drop",
    )


def prepare_train_test_splits(
    cleaned_df: pd.DataFrame,
    target_col: str = "label",
    test_size: float = ML_TEST_SIZE,
    random_state: int = RANDOM_SEED,
) -> dict[str, Any]:
    """
    Split cleaned DataFrame into train/test sets BEFORE fitting preprocessing transforms.

    Prevents data leakage by fitting `build_preprocessor()` only on `X_train`.
    """
    if target_col not in cleaned_df.columns:
        raise ValueError(f"Target column '{target_col}' is required for supervised ML splitting.")

    feature_df = cleaned_df[MODEL_FEATURE_COLUMNS].copy()
    target = cleaned_df[target_col].astype(int)

    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        feature_df,
        target,
        test_size=test_size,
        random_state=random_state,
        stratify=target if target.nunique() > 1 else None,
    )

    preprocessor = build_preprocessor()
    X_train_proc = preprocessor.fit_transform(X_train_raw)
    X_test_proc = preprocessor.transform(X_test_raw)

    feature_names = list(preprocessor.get_feature_names_out())

    return {
        "X_train_raw": X_train_raw,
        "X_test_raw": X_test_raw,
        "X_train": X_train_proc,
        "X_test": X_test_proc,
        "y_train": y_train.reset_index(drop=True),
        "y_test": y_test.reset_index(drop=True),
        "preprocessor": preprocessor,
        "feature_names": feature_names,
    }


def save_processed_dataset(
    cleaned_df: pd.DataFrame,
    output_path: str | Path = DEFAULT_PROCESSED_CSV,
) -> Path:
    """Save the cleaned traffic DataFrame to CSV."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    cleaned_df.to_csv(out, index=False)
    return out
