"""
Module 3: Node Categorization (`src/node_categorization.py`)

Responsibilities:
- Identify observable wireless nodes (MAC addresses) from preprocessed traffic.
- Categorize each node into one of:
    1. Access Point (AP)
    2. Client
    3. Suspected/Rogue
- Never mark an unknown node as malicious purely because it is absent from the
  authorized inventory; require concrete anomaly indicators.

Limitations (documented for transparency):
- MAC addresses can be randomized (modern mobile OSes) or spoofed by an attacker.
- In encrypted WPA2/WPA3 networks, upper-layer payload identities are hidden;
  categorization relies solely on observable 802.11 metadata and configurable baselines.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

from config.settings import AUTHORIZED_APS, SIGNATURE_THRESHOLDS

IGNORED_MACS = {"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}

CATEGORIZATION_LIMITATIONS = [
    "MAC addresses can be spoofed in 802.11 management/data frames; MAC identity alone is not proof.",
    "Modern smartphones use MAC randomization during probe scanning, creating transient unknown MACs.",
    "Protected WPA2/WPA3 data payloads remain encrypted; categorization uses only observable frame metadata.",
    "Unknown MACs without anomaly indicators are categorized neutrally (Client or Access Point), not Rogue.",
]


def categorize_nodes(
    df: pd.DataFrame,
    authorized_aps: dict[str, dict[str, Any]] | None = None,
    thresholds: dict[str, Any] | None = None,
) -> pd.DataFrame:
    """
    Analyze cleaned wireless traffic and categorize observed MAC addresses.

    Returns a DataFrame with columns:
        mac_address, node_category, associated_bssid, ssid, channels_seen,
        packet_count, avg_signal_dbm, reason, first_seen, last_seen
    """
    if df.empty:
        return pd.DataFrame(
            columns=[
                "mac_address",
                "node_category",
                "associated_bssid",
                "ssid",
                "channels_seen",
                "packet_count",
                "avg_signal_dbm",
                "reason",
                "first_seen",
                "last_seen",
            ]
        )

    auth_map = {k.lower(): v for k, v in (authorized_aps if authorized_aps is not None else AUTHORIZED_APS).items()}
    th = thresholds if thresholds is not None else SIGNATURE_THRESHOLDS

    authorized_ssids = {
        info.get("ssid", ""): mac for mac, info in auth_map.items() if info.get("ssid")
    }
    # Map each authorized SSID to all legitimate BSSIDs for that SSID
    ssid_to_auth_bssids: dict[str, set[str]] = {}
    for mac, info in auth_map.items():
        ssid_val = info.get("ssid", "")
        if ssid_val:
            ssid_to_auth_bssids.setdefault(ssid_val, set()).add(mac)

    unique_macs = sorted(
        {m for m in df["source_mac"].dropna().astype(str).str.lower() if m not in IGNORED_MACS}
    )

    records: list[dict[str, Any]] = []
    for mac in unique_macs:
        node_df = df[df["source_mac"] == mac]
        subtypes = set(node_df["frame_subtype"].astype(str))
        ssids = [s for s in node_df["ssid"].astype(str).unique() if s]
        primary_ssid = ssids[0] if ssids else ""
        bssids = [b for b in node_df["bssid"].astype(str).unique() if b not in IGNORED_MACS]
        associated_bssid = bssids[0] if bssids else ""
        channels = sorted({int(c) for c in node_df["channel"].dropna() if int(c) > 0})
        channels_str = ",".join(str(c) for c in channels) if channels else "0"

        avg_signal = (
            round(float(node_df["signal_dbm"].dropna().mean()), 2)
            if not node_df["signal_dbm"].dropna().empty
            else None
        )
        first_seen = str(node_df["timestamp"].min())
        last_seen = str(node_df["timestamp"].max())

        max_deauth = int(node_df["deauth_count_window"].max()) if "deauth_count_window" in node_df else 0
        max_arp = int(node_df["arp_count_window"].max()) if "arp_count_window" in node_df else 0
        max_rssi_delta = float(node_df["rssi_delta"].max()) if "rssi_delta" in node_df else 0.0
        beacon_vals = node_df.loc[node_df["frame_subtype"] == "Beacon", "beacon_interval"].dropna()

        reasons: list[str] = []
        is_beacon_sender = bool({"Beacon", "Probe Response"} & subtypes)

        # Check observable anomaly indicators (never mark unknown MAC malicious without evidence)
        if mac in auth_map:
            expected_ch = int(auth_map[mac]["expected_channel"])
            unexpected_channels = [c for c in channels if c != expected_ch]
            if unexpected_channels and is_beacon_sender:
                reasons.append(
                    f"Authorized AP BSSID observed on unexpected channel(s) {unexpected_channels} "
                    f"(expected {expected_ch})"
                )
            if max_deauth >= th["deauth_burst_count"]:
                reasons.append(f"High deauth/disassoc burst count ({max_deauth})")
        else:
            # Unauthorized BSSID broadcasting an authorized SSID -> Evil Twin indicator
            spoofed_ssids = [s for s in ssids if s in authorized_ssids and is_beacon_sender]
            if spoofed_ssids:
                reasons.append(
                    f"Unlisted BSSID broadcasting protected SSID(s) {spoofed_ssids} (Evil Twin indicator)"
                )
            if max_deauth >= th["deauth_burst_count"]:
                reasons.append(f"High deauth/disassoc burst count ({max_deauth})")
            if max_arp >= th["arp_count_window" if "arp_count_window" in th else "arp_gratuitous_burst"]:
                reasons.append(f"Elevated ARP burst count ({max_arp})")

        if not beacon_vals.empty:
            out_of_range = [
                float(b)
                for b in beacon_vals
                if b > 0 and (b < th["beacon_interval_min_tu"] or b > th["beacon_interval_max_tu"])
            ]
            if out_of_range:
                reasons.append(f"Abnormal beacon interval TU ({out_of_range[0]:.0f})")

        if max_rssi_delta >= th["rssi_anomaly_delta_dbm"] and (is_beacon_sender or max_deauth > 0 or max_arp > 0):
            reasons.append(f"RSSI anomaly delta ({max_rssi_delta:.1f} dBm)")

        if reasons:
            category = "Suspected/Rogue"
            reason_text = "; ".join(reasons)
        elif mac in auth_map:
            category = "Access Point (AP)"
            reason_text = f"Matches authorized AP inventory ({auth_map[mac]['ssid']}, ch {auth_map[mac]['expected_channel']})"
        elif is_beacon_sender:
            category = "Access Point (AP)"
            reason_text = "Observed Beacon/Probe Response sender with no spoofing or anomaly indicators"
        else:
            category = "Client"
            reason_text = "Observed client/station traffic with no suspicious indicators"

        records.append(
            {
                "mac_address": mac,
                "node_category": category,
                "associated_bssid": associated_bssid,
                "ssid": primary_ssid,
                "channels_seen": channels_str,
                "packet_count": int(len(node_df)),
                "avg_signal_dbm": avg_signal,
                "reason": reason_text,
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
        )

    return pd.DataFrame(records).sort_values(["node_category", "packet_count"], ascending=[True, False]).reset_index(drop=True)
