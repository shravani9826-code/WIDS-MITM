"""Unit tests for Module 1: Data Collection and Traffic Capture."""

from __future__ import annotations

import pandas as pd
from scapy.all import Dot11, Raw

from src.data_collection import (
    channel_to_frequency,
    check_live_capture_support,
    extract_packet_features,
    frequency_to_channel,
    generate_synthetic_dataset,
    generate_synthetic_pcap,
    load_csv_dataset,
    load_pcap_file,
    summarize_channels,
)


def test_frequency_channel_conversion() -> None:
    assert frequency_to_channel(2437) == 6
    assert frequency_to_channel(5180) == 36
    assert frequency_to_channel(None) == 0
    assert channel_to_frequency(6) == 2437
    assert channel_to_frequency(36) == 5180


def test_generate_and_load_synthetic_csv(tmp_path) -> None:
    csv_path = tmp_path / "syn.csv"
    df1 = generate_synthetic_dataset(n_samples=200, seed=42, output_csv=csv_path)
    df2 = generate_synthetic_dataset(n_samples=200, seed=42, output_csv=None)

    assert csv_path.exists()
    assert len(df1) == 200
    assert set(df1["label"].unique()) == {0, 1}
    assert df1["channel"].nunique() >= 3
    pd.testing.assert_frame_equal(df1, df2)

    loaded = load_csv_dataset(csv_path)
    assert len(loaded) == 200


def test_generate_and_load_synthetic_pcap(tmp_path) -> None:
    pcap_path = tmp_path / "test_multichannel.pcap"
    generate_synthetic_pcap(output_pcap=pcap_path, seed=42)
    assert pcap_path.exists()

    df = load_pcap_file(pcap_path)
    assert len(df) == 63
    assert set(df["channel"].unique()).issuperset({6, 11, 36})
    assert "Deauthentication" in set(df["frame_subtype"])
    assert "Beacon" in set(df["frame_subtype"])
    assert "ARP" in set(df["frame_subtype"])


def test_missing_radiotap_fields_handled_safely() -> None:
    pkt = Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2="11:22:33:44:55:66") / Raw(b"test")
    features = extract_packet_features(pkt)
    assert features["channel"] == 0
    assert features["source_mac"] == "11:22:33:44:55:66"
    assert features["frame_subtype"] == "Probe Request"


def test_summarize_channels_and_live_status() -> None:
    df = generate_synthetic_dataset(n_samples=100, seed=7, output_csv=None)
    summary = summarize_channels(df)
    assert not summary.empty
    assert summary["total_packets"].sum() == 100

    live_status = check_live_capture_support()
    assert live_status["live_monitor_mode_verified"] is False
