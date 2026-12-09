"""
Demo runner script executing the full WIDS pipeline on safe synthetic CSV or PCAP data.

Usage:
    python scripts/run_demo.py --source csv --max-rows 300
    python scripts/run_demo.py --source pcap
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.pipeline import run_wids_pipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full WIDS MITM detection demo pipeline.")
    parser.add_argument("--source", choices=["csv", "pcap"], default="csv", help="Input data source type.")
    parser.add_argument("--input", type=str, default=None, help="Optional custom CSV or PCAP path.")
    parser.add_argument("--max-rows", type=int, default=300, help="Row limit for CSV demo runs.")
    args = parser.parse_args()

    max_rows = args.max_rows if args.source == "csv" else None
    summary = run_wids_pipeline(
        source_type=args.source,
        input_path=args.input,
        max_rows=max_rows,
        clear_existing=True,
    )
    print("[OK] WIDS Pipeline completed successfully.")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
