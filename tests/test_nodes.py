"""Unit tests for Module 3: Node Categorization."""

from __future__ import annotations

import pandas as pd

from src.node_categorization import categorize_nodes
from src.preprocessing import clean_traffic_dataframe


def test_categorize_authorized_ap_unknown_client_and_rogue() -> None:
    raw = pd.DataFrame(
        [
            # Authorized AP on expected channel 6
            {
                "timestamp": "2026-12-01T09:00:00Z",
                "source_mac": "00:11:22:33:44:01",
                "destination_mac": "ff:ff:ff:ff:ff:ff",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Management",
                "frame_subtype": "Beacon",
                "channel": 6,
                "signal_dbm": -50.0,
                "packet_size": 180,
                "is_protected": 0,
                "beacon_interval": 100.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 1.0,
            },
            # Unknown client with normal traffic -> MUST NOT be marked Rogue just for being unknown
            {
                "timestamp": "2026-12-01T09:00:01Z",
                "source_mac": "aa:bb:cc:99:88:77",
                "destination_mac": "00:11:22:33:44:01",
                "bssid": "00:11:22:33:44:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Data",
                "frame_subtype": "QoS Data",
                "channel": 6,
                "signal_dbm": -54.0,
                "packet_size": 500,
                "is_protected": 1,
                "beacon_interval": 0.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 2.0,
            },
            # Unlisted neighboring AP with its own unlisted SSID -> Access Point (AP), not Rogue
            {
                "timestamp": "2026-12-01T09:00:02Z",
                "source_mac": "12:34:56:78:9a:bc",
                "destination_mac": "ff:ff:ff:ff:ff:ff",
                "bssid": "12:34:56:78:9a:bc",
                "ssid": "Guest-Neighbor",
                "frame_type": "Management",
                "frame_subtype": "Beacon",
                "channel": 1,
                "signal_dbm": -72.0,
                "packet_size": 170,
                "is_protected": 1,
                "beacon_interval": 100.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 1,
                "rssi_delta": 1.0,
            },
            # Rogue Evil Twin broadcasting protected SSID from unlisted BSSID
            {
                "timestamp": "2026-12-01T09:00:03Z",
                "source_mac": "de:ad:be:ef:00:01",
                "destination_mac": "ff:ff:ff:ff:ff:ff",
                "bssid": "de:ad:be:ef:00:01",
                "ssid": "CampusNet-Secure",
                "frame_type": "Management",
                "frame_subtype": "Beacon",
                "channel": 11,
                "signal_dbm": -32.0,
                "packet_size": 165,
                "is_protected": 0,
                "beacon_interval": 30.0,
                "deauth_count_window": 0,
                "arp_count_window": 0,
                "channel_switch_count": 2,
                "rssi_delta": 20.0,
            },
        ]
    )
    cleaned = clean_traffic_dataframe(raw)
    nodes = categorize_nodes(cleaned)
    by_mac = nodes.set_index("mac_address")["node_category"].to_dict()

    assert by_mac["00:11:22:33:44:01"] == "Access Point (AP)"
    assert by_mac["aa:bb:cc:99:88:77"] == "Client"
    assert by_mac["12:34:56:78:9a:bc"] == "Access Point (AP)"
    assert by_mac["de:ad:be:ef:00:01"] == "Suspected/Rogue"
