"""
Script to generate reproducible synthetic wireless traffic datasets (CSV and PCAP).

Usage:
    python scripts/generate_dataset.py --samples 1500
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DEFAULT_SYNTHETIC_CSV, DEFAULT_SYNTHETIC_PCAP, RANDOM_SEED
from src.data_collection import (
    generate_synthetic_dataset,
    generate_synthetic_pcap,
    summarize_channels,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate reproducible synthetic multi-channel Wi-Fi MITM dataset and PCAP."
    )
    parser.add_argument("--samples", type=int, default=1500, help="Number of CSV rows to generate.")
    parser.add_argument("--seed", type=int, default=RANDOM_SEED, help="Random seed.")
    args = parser.parse_args()

    df = generate_synthetic_dataset(
        n_samples=args.samples,
        seed=args.seed,
        output_csv=DEFAULT_SYNTHETIC_CSV,
    )
    pcap_path = generate_synthetic_pcap(output_pcap=DEFAULT_SYNTHETIC_PCAP, seed=args.seed)

    print(f"[OK] Synthetic CSV saved to: {DEFAULT_SYNTHETIC_CSV} ({len(df)} rows)")
    print("[INFO] Activity category counts:")
    print(df["activity_category"].value_counts().to_string())
    print("\n[INFO] Channel distribution:")
    print(summarize_channels(df).to_string(index=False))
    print(f"\n[OK] Synthetic PCAP saved to: {pcap_path}")


if __name__ == "__main__":
    main()
