"""
Module 5A: Signature-Based Detection (`src/signature_detector.py`)

Implements standalone, rule-based wireless MITM indicator detection separately
from the Random Forest machine learning module.

Documented Signatures:
1. SIG-01_DEAUTH_FLOOD          : High burst rate of Deauthentication/Disassociation frames.
2. SIG-02_EVIL_TWIN_SSID_CONFLICT: Unlisted BSSID broadcasting an authorized protected SSID.
3. SIG-03_AP_CHANNEL_ANOMALY    : Authorized AP BSSID observed on an unexpected channel or switching channels.
4. SIG-04_BEACON_INTERVAL_ANOMALY: Beacon interval outside expected [min, max] TU window.
5. SIG-05_RSSI_JUMP_ANOMALY     : Large signal-strength deviation on management/ARP frames.
6. SIG-06_ARP_SPOOF_INDICATOR   : Elevated ARP frame burst in bridged/LAN segment.

Important Disclaimer:
Signature matches identify *suspicious indicators* consistent with MITM preparation or
spoofing; they do NOT by themselves prove a confirmed MITM compromise.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

from config.settings import AUTHORIZED_APS, SIGNATURE_THRESHOLDS

SIGNATURE_CATALOG = {
    "SIG-01_DEAUTH_FLOOD": {
        "name": "Deauthentication / Disassociation Flood Indicator",
        "severity": "High",
        "category": "deauth_flood",
        "description": "Burst of 802.11 deauthentication or disassociation frames exceeding threshold.",
    },
    "SIG-02_EVIL_TWIN_SSID_CONFLICT": {
        "name": "Evil Twin SSID Conflict Indicator",
        "severity": "Critical",
        "category": "evil_twin_ap",
        "description": "Unlisted BSSID broadcasting an authorized protected SSID.",
    },
    "SIG-03_AP_CHANNEL_ANOMALY": {
        "name": "Multi-Channel AP Switching / Channel Mismatch",
        "severity": "High",
        "category": "channel_switch_mitm",
        "description": "Authorized AP BSSID observed on an unexpected channel or multiple channels.",
    },
    "SIG-04_BEACON_INTERVAL_ANOMALY": {
        "name": "Abnormal Beacon Interval",
        "severity": "Medium",
        "category": "evil_twin_ap",
        "description": "Beacon interval outside normal configured TU bounds.",
    },
    "SIG-05_RSSI_JUMP_ANOMALY": {
        "name": "Signal Strength (RSSI) Anomaly",
        "severity": "Medium",
        "category": "channel_switch_mitm",
        "description": "Abrupt RSSI deviation relative to baseline AP signal.",
    },
    "SIG-06_ARP_SPOOF_INDICATOR": {
        "name": "Elevated ARP Burst Indicator",
        "severity": "High",
        "category": "arp_spoof_indicator",
        "description": "High rate of ARP packets indicating possible ARP spoofing/MITM.",
    },
}

_SEVERITY_RANK = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _pick_higher_severity(sev_a: str, sev_b: str) -> str:
    return sev_a if _SEVERITY_RANK.get(sev_a, 0) >= _SEVERITY_RANK.get(sev_b, 0) else sev_b


def detect_signatures(
    cleaned_df: pd.DataFrame,
    authorized_aps: dict[str, dict[str, Any]] | None = None,
    thresholds: dict[str, Any] | None = None,
) -> pd.DataFrame:
    """
    Evaluate predefined signature rules on each preprocessed wireless record.

    Returns a DataFrame aligned with `cleaned_df.index` containing:
        signature_match (bool), signature_triggered (str), signature_category (str),
        signature_severity (str), signature_reason (str)
    """
    if cleaned_df.empty:
        return pd.DataFrame(
            columns=[
                "signature_match",
                "signature_triggered",
                "signature_category",
                "signature_severity",
                "signature_reason",
            ]
        )

    auth_map = {k.lower(): v for k, v in (authorized_aps if authorized_aps is not None else AUTHORIZED_APS).items()}
    th = thresholds if thresholds is not None else SIGNATURE_THRESHOLDS

    authorized_ssids = {info.get("ssid", "") for info in auth_map.values() if info.get("ssid")}

    results: list[dict[str, Any]] = []
    for _, row in cleaned_df.iterrows():
        triggered: list[str] = []
        reasons: list[str] = []
        severity = "None"
        category = "normal"

        subtype = str(row.get("frame_subtype", ""))
        bssid = str(row.get("bssid", "")).lower()
        src_mac = str(row.get("source_mac", "")).lower()
        ssid = str(row.get("ssid", ""))
        channel = int(row.get("channel", 0) or 0)
        deauth_cnt = int(row.get("deauth_count_window", 0) or 0)
        arp_cnt = int(row.get("arp_count_window", 0) or 0)
        ch_switch = int(row.get("channel_switch_count", 1) or 1)
        rssi_delta = float(row.get("rssi_delta", 0.0) or 0.0)
        beacon_iv = row.get("beacon_interval", 0.0)
        beacon_iv = 0.0 if pd.isna(beacon_iv) else float(beacon_iv)

        # SIG-01: Deauth / Disassociation flood
        if subtype == "Deauthentication" and deauth_cnt >= th["deauth_burst_count"]:
            sig_id = "SIG-01_DEAUTH_FLOOD"
            triggered.append(sig_id)
            reasons.append(f"Deauth burst {deauth_cnt} >= {th['deauth_burst_count']}")
            severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
            category = SIGNATURE_CATALOG[sig_id]["category"]
        elif subtype == "Disassociation" and deauth_cnt >= th["disassoc_burst_count"]:
            sig_id = "SIG-01_DEAUTH_FLOOD"
            triggered.append(sig_id)
            reasons.append(f"Disassoc burst {deauth_cnt} >= {th['disassoc_burst_count']}")
            severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
            category = SIGNATURE_CATALOG[sig_id]["category"]

        # SIG-02: Evil Twin SSID Conflict
        if (
            subtype in ("Beacon", "Probe Response")
            and ssid in authorized_ssids
            and bssid not in auth_map
            and bssid not in ("", "00:00:00:00:00:00")
        ):
            sig_id = "SIG-02_EVIL_TWIN_SSID_CONFLICT"
            triggered.append(sig_id)
            reasons.append(f"Protected SSID '{ssid}' broadcast by unlisted BSSID {bssid}")
            severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
            category = SIGNATURE_CATALOG[sig_id]["category"]

        # SIG-03: AP Channel Mismatch or Multi-Channel Switching
        if bssid in auth_map and channel > 0:
            expected_ch = int(auth_map[bssid]["expected_channel"])
            if (
                subtype in ("Beacon", "Probe Response", "Authentication")
                and channel != expected_ch
            ) or (ch_switch >= th["channel_switch_min_channels"] and src_mac == bssid):
                sig_id = "SIG-03_AP_CHANNEL_ANOMALY"
                triggered.append(sig_id)
                reasons.append(
                    f"Authorized BSSID {bssid} on ch {channel} (expected {expected_ch}, switches={ch_switch})"
                )
                severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
                if category == "normal":
                    category = SIGNATURE_CATALOG[sig_id]["category"]

        # SIG-04: Beacon interval anomaly
        if subtype == "Beacon" and beacon_iv > 0:
            if beacon_iv < th["beacon_interval_min_tu"] or beacon_iv > th["beacon_interval_max_tu"]:
                sig_id = "SIG-04_BEACON_INTERVAL_ANOMALY"
                triggered.append(sig_id)
                reasons.append(
                    f"Beacon interval {beacon_iv:.0f} TU outside [{th['beacon_interval_min_tu']}, {th['beacon_interval_max_tu']}]"
                )
                severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
                if category == "normal":
                    category = SIGNATURE_CATALOG[sig_id]["category"]

        # SIG-05: RSSI jump anomaly on management/ARP frames
        if (
            rssi_delta >= th["rssi_anomaly_delta_dbm"]
            and subtype in ("Beacon", "Probe Response", "Deauthentication", "Authentication", "ARP")
        ):
            sig_id = "SIG-05_RSSI_JUMP_ANOMALY"
            triggered.append(sig_id)
            reasons.append(f"RSSI delta {rssi_delta:.1f} dBm >= {th['rssi_anomaly_delta_dbm']}")
            severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
            if category == "normal":
                category = SIGNATURE_CATALOG[sig_id]["category"]

        # SIG-06: ARP burst indicator
        if subtype == "ARP" and arp_cnt >= th["arp_gratuitous_burst"]:
            sig_id = "SIG-06_ARP_SPOOF_INDICATOR"
            triggered.append(sig_id)
            reasons.append(f"ARP burst {arp_cnt} >= {th['arp_gratuitous_burst']}")
            severity = _pick_higher_severity(severity, SIGNATURE_CATALOG[sig_id]["severity"])
            category = SIGNATURE_CATALOG[sig_id]["category"]

        results.append(
            {
                "signature_match": bool(triggered),
                "signature_triggered": ", ".join(triggered) if triggered else "",
                "signature_category": category,
                "signature_severity": severity,
                "signature_reason": "; ".join(reasons) if reasons else "No signature rule matched",
            }
        )

    return pd.DataFrame(results, index=cleaned_df.index)
