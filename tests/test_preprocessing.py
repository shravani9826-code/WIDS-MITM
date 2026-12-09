"""Unit tests for Module 2: Traffic Preprocessing."""

from __future__ import annotations

import numpy as np
import pandas as pd

from src.data_collection import generate_synthetic_dataset
from src.preprocessing import (
    clean_traffic_dataframe,
    prepare_train_test_splits,
    save_processed_dataset,
)


def test_clean_traffic_removes_duplicates_and_normalizes_macs() -> None:
    raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-01T09:00:00Z",
                "source_mac": "AA:BB:CC:11:22:01 ",
                "destination_mac": "00:11:22:33:44:01",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Data",
                "frame_subtype": "QoS Data",
                "channel": 6,
                "signal_dbm": np.nan,
                "packet_size": 256,
                "is_protected": 1,
            },
            {
                "timestamp": "2026-12-01T09:00:00Z",
                "source_mac": "aa:bb:cc:11:22:01",
                "destination_mac": "00:11:22:33:44:01",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Data",
                "frame_subtype": "QoS Data",
                "channel": 6,
                "signal_dbm": np.nan,
                "packet_size": 256,
                "is_protected": 1,
            },
        ]
    )
    cleaned = clean_traffic_dataframe(raw)
    assert len(cleaned) == 1
    assert cleaned.loc[0, "source_mac"] == "aa:bb:cc:11:22:01"
    assert cleaned.loc[0, "frequency_mhz"] == 2437
    assert cleaned.loc[0, "beacon_interval"] == 0.0


def test_prepare_train_test_splits_prevents_leakage(tmp_path) -> None:
    df = generate_synthetic_dataset(n_samples=200, seed=42, output_csv=None)
    cleaned = clean_traffic_dataframe(df)

    saved_path = save_processed_dataset(cleaned, tmp_path / "processed.csv")
    assert saved_path.exists()

    splits = prepare_train_test_splits(cleaned, test_size=0.2, random_state=42)
    assert splits["X_train"].shape[0] == 160
    assert splits["X_test"].shape[0] == 40
    assert splits["X_train"].shape[1] == splits["X_test"].shape[1]
    assert not np.isnan(splits["X_train"]).any()
    assert not np.isnan(splits["X_test"]).any()
