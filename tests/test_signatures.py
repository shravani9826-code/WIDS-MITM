"""Unit tests for Module 5A: Signature-Based Detection."""

from __future__ import annotations

import pandas as pd

from src.preprocessing import clean_traffic_dataframe
from src.signature_detector import detect_signatures


def test_signature_rules_detect_deauth_evil_twin_and_normal() -> None:
    df = pd.DataFrame(
        [
            # Normal QoS data
            {
                "timestamp": "2026-12-01T09:00:00Z",
                "source_mac": "aa:bb:cc:11:22:01",
                "destination_mac": "00:11:22:33:44:01",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Data",
                "frame_subtype": "QoS Data",
                "channel": 6,
                "signal_dbm": -52.0,
                "packet_size": 400,
                "is_protected": 1,
                "beacon_interval": 0.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 1.0,
            },
            # Deauth flood signature
            {
                "timestamp": "2026-12-01T09:00:01Z",
                "source_mac": "de:ad:be:ef:00:01",
                "destination_mac": "aa:bb:cc:11:22:01",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Management",
                "frame_subtype": "Deauthentication",
                "channel": 6,
                "signal_dbm": -39.0,
                "packet_size": 40,
                "is_protected": 0,
                "beacon_interval": 0.0,
                "deauth_count_window": 18,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 8.0,
            },
            # Evil twin SSID conflict signature
            {
                "timestamp": "2026-12-01T09:00:02Z",
                "source_mac": "de:ad:be:ef:00:02",
                "destination_mac": "ff:ff:ff:ff:ff:ff",
                "bssid": "de:ad:be:ef:00:02",
                "ssid": "CampusNet-Secure",
                "frame_type": "Management",
                "frame_subtype": "Beacon",
                "channel": 11,
                "signal_dbm": -32.0,
                "packet_size": 170,
                "is_protected": 0,
                "beacon_interval": 30.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 20.0,
            },
        ]
    )
    cleaned = clean_traffic_dataframe(df)
    sig = detect_signatures(cleaned)

    assert sig.loc[0, "signature_match"] == False
    assert sig.loc[1, "signature_match"] == True
    assert "SIG-01_DEAUTH_FLOOD" in sig.loc[1, "signature_triggered"]
    assert sig.loc[2, "signature_match"] == True
    assert "SIG-02_EVIL_TWIN_SSID_CONFLICT" in sig.loc[2, "signature_triggered"]
    assert "SIG-04_BEACON_INTERVAL_ANOMALY" in sig.loc[2, "signature_triggered"]
