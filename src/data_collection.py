"""
Module 1: Data Collection and Traffic Capture (`src/data_collection.py`)

Responsibilities:
- Load labelled wireless traffic CSV datasets (synthetic or external).
- Parse offline 802.11 `.pcap` / `.pcapng` files using Scapy and extract metadata.
- Generate safe synthetic multi-channel wireless traffic (both CSV datasets and `.pcap` files)
  for academic testing and demonstration without interacting with real Wi-Fi networks.
- Report honest Windows 11 live-capture capability status (Npcap / monitor-mode check).
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scapy.all import (
    ARP,
    Dot11,
    Dot11AssoReq,
    Dot11Auth,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Dot11QoS,
    Ether,
    LLC,
    RadioTap,
    Raw,
    SNAP,
    rdpcap,
    wrpcap,
)

from config.settings import (
    AUTHORIZED_APS,
    DEFAULT_SYNTHETIC_CSV,
    DEFAULT_SYNTHETIC_PCAP,
    RANDOM_SEED,
    SUPPORTED_24GHZ_CHANNELS,
    SUPPORTED_5GHZ_CHANNELS,
)

logger = logging.getLogger(__name__)

# Standard 802.11 subtype names by (type, subtype)
_MGMT_SUBTYPES = {
    0: "Association Request",
    1: "Association Response",
    4: "Probe Request",
    5: "Probe Response",
    8: "Beacon",
    10: "Disassociation",
    11: "Authentication",
    12: "Deauthentication",
}
_CTRL_SUBTYPES = {
    10: "PS-Poll",
    11: "RTS",
    12: "CTS",
    13: "ACK",
}
_DATA_SUBTYPES = {
    0: "Data",
    4: "Null Data",
    8: "QoS Data",
    12: "QoS Null",
}
_FRAME_TYPES = {0: "Management", 1: "Control", 2: "Data"}

REQUIRED_COLUMNS = [
    "timestamp",
    "source_mac",
    "destination_mac",
    "bssid",
    "ssid",
    "frame_type",
    "frame_subtype",
    "channel",
    "frequency_mhz",
    "signal_dbm",
    "packet_size",
    "is_protected",
    "beacon_interval",
]


def frequency_to_channel(freq_mhz: int | float | None) -> int:
    """Convert an 802.11 center frequency in MHz to its Wi-Fi channel number."""
    if freq_mhz is None or pd.isna(freq_mhz):
        return 0
    freq = int(freq_mhz)
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5180 <= freq <= 5825:
        return (freq - 5000) // 5
    return 0


def channel_to_frequency(channel: int) -> int:
    """Convert a standard 2.4 GHz or 5 GHz Wi-Fi channel number to MHz."""
    if channel == 14:
        return 2484
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if 36 <= channel <= 165:
        return 5000 + channel * 5
    return 0


def check_live_capture_support() -> dict[str, Any]:
    """
    Check whether local Windows environment appears to have Npcap installed.

    Note: Even if Npcap is present, raw 802.11 monitor mode and multi-channel hopping
    on Windows 11 depend strictly on specific Wi-Fi adapter hardware and drivers.
    """
    npcap_dir = Path(r"C:\Windows\System32\Npcap")
    npcap_installed = npcap_dir.exists()
    return {
        "os": os.name,
        "npcap_installed": npcap_installed,
        "live_monitor_mode_verified": False,
        "recommended_mode": "offline_pcap_or_synthetic_dataset",
        "message": (
            "Npcap detected, but Windows 802.11 monitor-mode/multi-channel capture "
            "requires compatible adapter drivers and manual verification."
            if npcap_installed
            else "Npcap is not installed. Use offline PCAP files or safe synthetic datasets."
        ),
    }


def _safe_mac(mac_value: Any, default: str = "00:00:00:00:00:00") -> str:
    """Normalize MAC addresses to lowercase colon-separated format."""
    if not mac_value or not isinstance(mac_value, str):
        return default
    return mac_value.strip().lower()


def _extract_ssid(packet: Any) -> str:
    """Extract SSID from 802.11 Information Elements (Tag ID 0) safely."""
    elt = packet.getlayer(Dot11Elt)
    while elt is not None:
        if getattr(elt, "ID", None) == 0:
            raw_info = getattr(elt, "info", b"")
            if isinstance(raw_info, bytes):
                return raw_info.decode("utf-8", errors="ignore").strip("\x00")
            return str(raw_info)
        elt = elt.payload.getlayer(Dot11Elt) if hasattr(elt, "payload") else None
    return ""


def _resolve_frame_subtype(frame_type_num: int, subtype_num: int, packet: Any) -> str:
    """Map numeric 802.11 type/subtype (and optional ARP layer) to a readable label."""
    if packet.haslayer(ARP):
        return "ARP"
    if frame_type_num == 0:
        return _MGMT_SUBTYPES.get(subtype_num, f"Mgmt-{subtype_num}")
    if frame_type_num == 1:
        return _CTRL_SUBTYPES.get(subtype_num, f"Ctrl-{subtype_num}")
    if frame_type_num == 2:
        return _DATA_SUBTYPES.get(subtype_num, f"Data-{subtype_num}")
    return "Unknown"


def extract_packet_features(packet: Any) -> dict[str, Any]:
    """
    Extract normalized wireless metadata from a single Scapy packet.

    Handles missing RadioTap or Dot11 fields gracefully without raising exceptions.
    """
    pkt_time = float(getattr(packet, "time", 0.0) or 0.0)
    if pkt_time > 0:
        ts = datetime.fromtimestamp(pkt_time, tz=timezone.utc).isoformat()
    else:
        ts = datetime.now(tz=timezone.utc).isoformat()

    freq_mhz = 0
    channel = 0
    signal_dbm = np.nan

    if packet.haslayer(RadioTap):
        rt = packet.getlayer(RadioTap)
        freq_val = getattr(rt, "ChannelFrequency", None)
        if freq_val is not None:
            freq_mhz = int(freq_val)
            channel = frequency_to_channel(freq_mhz)
        elif "Channel" in getattr(rt, "fields", {}):
            raw_ch = int(rt.fields["Channel"])
            if raw_ch > 1000:
                freq_mhz = raw_ch
                channel = frequency_to_channel(freq_mhz)
            else:
                channel = raw_ch
                freq_mhz = channel_to_frequency(channel)

        rssi_val = getattr(rt, "dBm_AntSignal", None)
        if rssi_val is not None:
            try:
                signal_dbm = float(rssi_val)
            except (TypeError, ValueError):
                signal_dbm = np.nan

    if packet.haslayer(Dot11):
        dot11 = packet.getlayer(Dot11)
        frame_type_num = int(getattr(dot11, "type", -1))
        subtype_num = int(getattr(dot11, "subtype", -1))
        frame_type = _FRAME_TYPES.get(frame_type_num, "Unknown")
        frame_subtype = _resolve_frame_subtype(frame_type_num, subtype_num, packet)

        dst_mac = _safe_mac(getattr(dot11, "addr1", None))
        src_mac = _safe_mac(getattr(dot11, "addr2", None))
        bssid = _safe_mac(getattr(dot11, "addr3", None))

        fc_field = getattr(dot11, "FCfield", 0)
        try:
            fc_val = int(getattr(fc_field, "value", fc_field))
            is_protected = 1 if ("protected" in str(fc_field).lower() or (fc_val & 0x40)) else 0
        except (TypeError, ValueError):
            is_protected = 0

        ssid = _extract_ssid(packet)
        beacon_interval = (
            float(getattr(packet.getlayer(Dot11Beacon), "beacon_interval", np.nan))
            if packet.haslayer(Dot11Beacon)
            else np.nan
        )
    elif packet.haslayer(Ether):
        eth = packet.getlayer(Ether)
        frame_type = "Ethernet"
        frame_subtype = "ARP" if packet.haslayer(ARP) else "Ethernet-Frame"
        src_mac = _safe_mac(getattr(eth, "src", None))
        dst_mac = _safe_mac(getattr(eth, "dst", None))
        bssid = "00:00:00:00:00:00"
        ssid = ""
        is_protected = 0
        beacon_interval = np.nan
    else:
        frame_type = "Unknown"
        frame_subtype = "Unknown"
        src_mac = "00:00:00:00:00:00"
        dst_mac = "00:00:00:00:00:00"
        bssid = "00:00:00:00:00:00"
        ssid = ""
        is_protected = 0
        beacon_interval = np.nan

    return {
        "timestamp": ts,
        "source_mac": src_mac,
        "destination_mac": dst_mac,
        "bssid": bssid,
        "ssid": ssid,
        "frame_type": frame_type,
        "frame_subtype": frame_subtype,
        "channel": int(channel),
        "frequency_mhz": int(freq_mhz),
        "signal_dbm": signal_dbm,
        "packet_size": int(len(packet)),
        "is_protected": int(is_protected),
        "beacon_interval": beacon_interval,
        "data_source": "pcap_offline",
    }


def load_pcap_file(pcap_path: str | Path) -> pd.DataFrame:
    """Read an offline `.pcap` or `.pcapng` file with Scapy and return a DataFrame."""
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    packets = rdpcap(str(path))
    rows = [extract_packet_features(pkt) for pkt in packets]
    if not rows:
        return pd.DataFrame(columns=REQUIRED_COLUMNS + ["data_source"])
    return pd.DataFrame(rows)


def load_csv_dataset(
    csv_path: str | Path,
    column_mapping: dict[str, str] | None = None,
    data_source_label: str = "external_csv",
) -> pd.DataFrame:
    """
    Load a labelled CSV wireless dataset and ensure standard WIDS columns exist.

    Args:
        csv_path: Path to CSV file.
        column_mapping: Optional mapping from external CSV column names to WIDS standard names.
        data_source_label: Tag stored in `data_source` column if missing.
    """
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"CSV dataset not found: {path}")

    df = pd.read_csv(path)
    if column_mapping:
        df = df.rename(columns=column_mapping)

    for col in REQUIRED_COLUMNS:
        if col not in df.columns:
            if col in ("channel", "frequency_mhz", "packet_size", "is_protected"):
                df[col] = 0
            elif col in ("signal_dbm", "beacon_interval"):
                df[col] = np.nan
            else:
                df[col] = ""

    if "data_source" not in df.columns:
        df["data_source"] = data_source_label

    return df


def summarize_channels(df: pd.DataFrame) -> pd.DataFrame:
    """Compute channel-wise traffic counts and suspicious counts (if labels are present)."""
    if df.empty or "channel" not in df.columns:
        return pd.DataFrame(columns=["channel", "total_packets", "suspicious_packets", "normal_packets"])

    grouped = df.groupby("channel", dropna=False).agg(
        total_packets=("channel", "count"),
    )
    if "label" in df.columns:
        grouped["suspicious_packets"] = df.groupby("channel")["label"].apply(lambda s: int((s == 1).sum()))
        grouped["normal_packets"] = df.groupby("channel")["label"].apply(lambda s: int((s == 0).sum()))
    else:
        grouped["suspicious_packets"] = 0
        grouped["normal_packets"] = grouped["total_packets"]

    return grouped.reset_index().sort_values("channel").reset_index(drop=True)


def generate_synthetic_dataset(
    n_samples: int = 1200,
    seed: int = RANDOM_SEED,
    output_csv: str | Path | None = DEFAULT_SYNTHETIC_CSV,
) -> pd.DataFrame:
    """
    Generate a reproducible synthetic labelled multi-channel Wi-Fi dataset.

    Classes generated:
    - normal (label=0): Legitimate protected WPA2/WPA3 beacons, probes, and QoS data across channels 1, 6, 11, 36, 40.
    - deauth_flood (label=1): High-rate deauthentication/disassociation frames targeting protected clients.
    - evil_twin_ap (label=1): Rogue BSSID broadcasting an authorized SSID on an unexpected channel with abnormal RSSI/beacon interval.
    - channel_switch_mitm (label=1): Multi-channel MITM relay pattern switching channels while spoofing protected AP BSSID.
    - arp_spoof_indicator (label=1): Elevated gratuitous ARP / unexpected control bursts in bridge/MITM segment.

    Note: Synthetic data is explicitly marked (`data_source="synthetic_csv"`) and includes controlled
    realism noise; it does NOT represent real captured wireless attacks.
    """
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)

    ap_items = list(AUTHORIZED_APS.items())
    client_macs = [f"aa:bb:cc:11:22:{i:02x}" for i in range(1, 16)]
    rogue_macs = ["de:ad:be:ef:00:01", "de:ad:be:ef:00:02", "fe:ed:fa:ce:10:03"]

    n_normal = int(n_samples * 0.60)
    n_attack = n_samples - n_normal
    attack_types = ["deauth_flood", "evil_twin_ap", "channel_switch_mitm", "arp_spoof_indicator"]

    rows: list[dict[str, Any]] = []
    for idx in range(n_samples):
        ts = (base_time + timedelta(milliseconds=idx * 150)).isoformat()
        is_attack = idx >= n_normal

        if not is_attack:
            bssid, ap_info = ap_items[idx % len(ap_items)]
            ssid = ap_info["ssid"]
            channel = int(ap_info["expected_channel"])
            # Include occasional legitimate multi-channel client probe traffic
            if rng.random() < 0.15:
                channel = int(rng.choice(SUPPORTED_24GHZ_CHANNELS[:3] + SUPPORTED_5GHZ_CHANNELS[:2]))
                frame_type = "Management"
                frame_subtype = "Probe Request"
                src_mac = str(rng.choice(client_macs))
                dst_mac = "ff:ff:ff:ff:ff:ff"
                is_protected = 0
                packet_size = int(rng.integers(70, 140))
                beacon_interval = np.nan
            elif rng.random() < 0.30:
                frame_type = "Management"
                frame_subtype = str(rng.choice(["Beacon", "Beacon", "Probe Response"]))
                src_mac = bssid
                dst_mac = "ff:ff:ff:ff:ff:ff"
                is_protected = 0
                packet_size = int(rng.integers(140, 260))
                beacon_interval = float(rng.choice([100, 100, 100, 102])) if frame_subtype == "Beacon" else np.nan
            else:
                frame_type = "Data"
                frame_subtype = str(rng.choice(["QoS Data", "Data"]))
                src_mac = str(rng.choice(client_macs))
                dst_mac = bssid
                is_protected = 1
                packet_size = int(rng.integers(120, 1480))
                beacon_interval = np.nan

            signal_dbm = float(np.round(rng.normal(-52.0, 5.5), 2))
            # Include occasional benign roaming/burst noise in ~4% of normal frames
            if rng.random() < 0.04:
                deauth_win = int(rng.integers(3, 8))
                arp_win = int(rng.integers(2, 6))
                rssi_delta = float(np.round(abs(rng.normal(11.0, 4.0)), 2))
            else:
                deauth_win = int(rng.choice([0, 0, 0, 1, 2]))
                arp_win = int(rng.choice([0, 0, 1, 2]))
                rssi_delta = float(np.round(abs(rng.normal(2.5, 2.0)), 2))
            ch_switch_cnt = int(rng.choice([1, 1, 1, 2])) if frame_subtype == "Probe Request" else 1
            activity_category = "normal"
            label = 0
        else:
            attack_cat = attack_types[(idx - n_normal) % len(attack_types)]
            bssid, ap_info = ap_items[(idx - n_normal) % len(ap_items)]
            ssid = ap_info["ssid"]

            if attack_cat == "deauth_flood":
                frame_type = "Management"
                frame_subtype = str(rng.choice(["Deauthentication", "Disassociation"]))
                src_mac = str(rng.choice(rogue_macs))
                dst_mac = str(rng.choice(client_macs))
                channel = int(ap_info["expected_channel"])
                is_protected = 0
                packet_size = int(rng.integers(26, 64))
                beacon_interval = np.nan
                signal_dbm = float(np.round(rng.normal(-40.0, 6.0), 2))
                deauth_win = int(rng.integers(11, 45))
                arp_win = int(rng.choice([0, 1]))
                ch_switch_cnt = 1
                rssi_delta = float(np.round(abs(rng.normal(12.0, 5.0)), 2))

            elif attack_cat == "evil_twin_ap":
                frame_type = "Management"
                frame_subtype = str(rng.choice(["Beacon", "Probe Response"]))
                src_mac = str(rng.choice(rogue_macs))
                bssid = src_mac  # Spoofed SSID under a rogue BSSID
                dst_mac = "ff:ff:ff:ff:ff:ff"
                # Broadcast on a conflicting channel
                alt_channels = [c for c in [1, 6, 11, 36, 40] if c != ap_info["expected_channel"]]
                channel = int(rng.choice(alt_channels))
                is_protected = int(rng.choice([0, 0, 1]))
                packet_size = int(rng.integers(130, 240))
                beacon_interval = float(rng.choice([25, 30, 220, 250]))
                signal_dbm = float(np.round(rng.normal(-33.0, 4.5), 2))
                deauth_win = int(rng.integers(2, 12))
                arp_win = int(rng.choice([0, 1, 2]))
                ch_switch_cnt = int(rng.choice([2, 3]))
                rssi_delta = float(np.round(abs(rng.normal(21.0, 4.0)), 2))

            elif attack_cat == "channel_switch_mitm":
                frame_type = "Management"
                frame_subtype = str(rng.choice(["Beacon", "Authentication", "Deauthentication"]))
                # Spoof only AP #3 BSSID directly or use a rogue relay MAC so AP #1/#2 stay baseline APs
                src_mac = bssid if bssid.endswith("03") else str(rng.choice(rogue_macs))
                dst_mac = str(rng.choice(client_macs))
                channel = int(rng.choice([1, 6, 11, 36, 40, 44]))
                is_protected = 0
                packet_size = int(rng.integers(45, 220))
                beacon_interval = 100.0 if frame_subtype == "Beacon" else np.nan
                signal_dbm = float(np.round(rng.normal(-44.0, 7.0), 2))
                deauth_win = int(rng.integers(5, 18))
                arp_win = int(rng.integers(1, 5))
                ch_switch_cnt = int(rng.integers(2, 5))
                rssi_delta = float(np.round(abs(rng.normal(19.0, 4.5)), 2))

            else:  # arp_spoof_indicator
                frame_type = "Data"
                frame_subtype = "ARP"
                src_mac = str(rng.choice(rogue_macs))
                dst_mac = str(rng.choice(client_macs))
                channel = int(ap_info["expected_channel"])
                is_protected = 0
                packet_size = int(rng.integers(60, 96))
                beacon_interval = np.nan
                signal_dbm = float(np.round(rng.normal(-46.0, 5.0), 2))
                deauth_win = int(rng.choice([0, 1, 3]))
                arp_win = int(rng.integers(7, 25))
                ch_switch_cnt = 1
                rssi_delta = float(np.round(abs(rng.normal(14.0, 4.5)), 2))

            activity_category = attack_cat
            label = 1

        rows.append(
            {
                "timestamp": ts,
                "source_mac": src_mac,
                "destination_mac": dst_mac,
                "bssid": bssid,
                "ssid": ssid,
                "frame_type": frame_type,
                "frame_subtype": frame_subtype,
                "channel": channel,
                "frequency_mhz": channel_to_frequency(channel),
                "signal_dbm": signal_dbm,
                "packet_size": packet_size,
                "is_protected": is_protected,
                "beacon_interval": beacon_interval,
                "deauth_count_window": deauth_win,
                "arp_count_window": arp_win,
                "channel_switch_count": ch_switch_cnt,
                "rssi_delta": rssi_delta,
                "activity_category": activity_category,
                "label": label,
                "data_source": "synthetic_csv",
            }
        )

    df = pd.DataFrame(rows)

    # Inject a small amount of realistic missingness in optional telemetry (signal/beacon)
    miss_idx = rng.choice(df.index, size=max(1, int(0.02 * len(df))), replace=False)
    df.loc[miss_idx, "signal_dbm"] = np.nan

    # Shuffle deterministically so normal and suspicious rows are interleaved
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    if output_csv is not None:
        out_path = Path(output_csv)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out_path, index=False)

    return df


def generate_synthetic_pcap(
    output_pcap: str | Path = DEFAULT_SYNTHETIC_PCAP,
    seed: int = RANDOM_SEED,
) -> Path:
    """
    Create a safe synthetic multi-channel 802.11 `.pcap` file using Scapy.

    Contains normal beacons/protected data frames plus safe synthetic suspicious
    deauthentication bursts and conflicting-channel Evil Twin beacons for testing.
    """
    rng = np.random.default_rng(seed)
    out_path = Path(output_pcap)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    packets = []
    base_ts = 1796115600.0  # Fixed deterministic epoch timestamp

    legit_bssid = "00:11:22:33:44:01"
    legit_bssid_5g = "00:11:22:33:44:02"
    client_mac = "aa:bb:cc:11:22:01"
    rogue_bssid = "de:ad:be:ef:00:01"

    def _rt(channel: int, rssi: int) -> RadioTap:
        return RadioTap(
            present="Channel+dBm_AntSignal",
            ChannelFrequency=channel_to_frequency(channel),
            dBm_AntSignal=rssi,
        )

    # 1. Normal beacons across Channel 6 (2.4 GHz) and Channel 36 (5 GHz)
    for i in range(10):
        pkt = (
            _rt(6, int(-52 + rng.integers(-3, 4)))
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=legit_bssid, addr3=legit_bssid)
            / Dot11Beacon(beacon_interval=100, cap="ESS+privacy")
            / Dot11Elt(ID="SSID", info="CampusNet-Secure")
        )
        pkt.time = base_ts + i * 0.1
        packets.append(pkt)

        pkt_5g = (
            _rt(36, int(-55 + rng.integers(-3, 4)))
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=legit_bssid_5g, addr3=legit_bssid_5g)
            / Dot11Beacon(beacon_interval=100, cap="ESS+privacy")
            / Dot11Elt(ID="SSID", info="CampusNet-Secure")
        )
        pkt_5g.time = base_ts + i * 0.1 + 0.05
        packets.append(pkt_5g)

    # 2. Normal protected QoS Data frames on Channel 6
    for i in range(15):
        pkt = (
            _rt(6, int(-50 + rng.integers(-4, 4)))
            / Dot11(
                type=2,
                subtype=8,
                FCfield=0x41,  # 0x01 (to-DS) | 0x40 (Protected Frame)
                addr1=legit_bssid,
                addr2=client_mac,
                addr3=legit_bssid,
            )
            / Dot11QoS()
            / Raw(load=b"\xaa" * 128)
        )
        pkt.time = base_ts + 2.0 + i * 0.08
        packets.append(pkt)

    # 3. Synthetic Deauthentication burst on Channel 6
    for i in range(14):
        pkt = (
            _rt(6, -39)
            / Dot11(type=0, subtype=12, addr1=client_mac, addr2=legit_bssid, addr3=legit_bssid)
            / Dot11Deauth(reason=7)
        )
        pkt.time = base_ts + 4.0 + i * 0.02
        packets.append(pkt)

    # 4. Synthetic Evil Twin AP beacons (same SSID "CampusNet-Secure", rogue BSSID on Channel 11)
    for i in range(6):
        pkt = (
            _rt(11, -32)
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=rogue_bssid, addr3=rogue_bssid)
            / Dot11Beacon(beacon_interval=30, cap="ESS")
            / Dot11Elt(ID="SSID", info="CampusNet-Secure")
        )
        pkt.time = base_ts + 5.0 + i * 0.05
        packets.append(pkt)

    # 5. Synthetic ARP frames on Channel 6 (unprotected test bridge frames)
    for i in range(8):
        pkt = (
            _rt(6, -45)
            / Dot11(type=2, subtype=0, addr1=client_mac, addr2=rogue_bssid, addr3=legit_bssid)
            / LLC()
            / SNAP()
            / ARP(op=2, hwsrc=rogue_bssid, psrc="192.168.10.1", pdst="192.168.10.25")
        )
        pkt.time = base_ts + 6.0 + i * 0.03
        packets.append(pkt)

    wrpcap(str(out_path), packets)
    return out_path
