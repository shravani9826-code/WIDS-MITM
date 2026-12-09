"""
Main CLI Entry Point for the WIDS Multi-Channel MITM Framework (`main.py`)

Provides simple commands for every stage of the college mini-project:
    python main.py generate          # Generate reproducible synthetic CSV & PCAP
    python main.py train             # Preprocess data and train Random Forest model
    python main.py detect --source pcap  # Run detection pipeline (csv or pcap)
    python main.py dashboard         # Start the Flask monitoring dashboard
    python main.py run-all           # Run generate -> train -> detect -> dashboard
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    DEFAULT_EVALUATION_PATH,
    DEFAULT_MODEL_PATH,
    DEFAULT_PROCESSED_CSV,
    DEFAULT_SYNTHETIC_CSV,
    DEFAULT_SYNTHETIC_PCAP,
    FLASK_DEBUG,
    FLASK_HOST,
    FLASK_PORT,
)
from dashboard.app import create_app
from src.data_collection import (
    check_live_capture_support,
    generate_synthetic_dataset,
    generate_synthetic_pcap,
    load_csv_dataset,
)
from src.ml_engine import save_model_and_evaluation, train_random_forest
from src.pipeline import run_wids_pipeline
from src.preprocessing import clean_traffic_dataframe, save_processed_dataset


def cmd_generate(args: argparse.Namespace) -> None:
    df = generate_synthetic_dataset(n_samples=args.samples, output_csv=DEFAULT_SYNTHETIC_CSV)
    pcap = generate_synthetic_pcap(output_pcap=DEFAULT_SYNTHETIC_PCAP)
    print(f"[OK] Generated synthetic CSV: {DEFAULT_SYNTHETIC_CSV} ({len(df)} rows)")
    print(f"[OK] Generated synthetic PCAP: {pcap}")


def cmd_train(_args: argparse.Namespace) -> None:
    if not DEFAULT_SYNTHETIC_CSV.exists():
        raw_df = generate_synthetic_dataset(output_csv=DEFAULT_SYNTHETIC_CSV)
    else:
        raw_df = load_csv_dataset(DEFAULT_SYNTHETIC_CSV, data_source_label="synthetic_csv")

    cleaned_df = clean_traffic_dataframe(raw_df)
    save_processed_dataset(cleaned_df, DEFAULT_PROCESSED_CSV)
    res = train_random_forest(cleaned_df, dataset_source=DEFAULT_SYNTHETIC_CSV.name, is_synthetic=True)
    m_path, e_path = save_model_and_evaluation(
        res["model_pipeline"],
        res["evaluation"],
        model_path=DEFAULT_MODEL_PATH,
        evaluation_path=DEFAULT_EVALUATION_PATH,
    )
    print(f"[OK] Model saved: {m_path}")
    print(f"[OK] Evaluation saved: {e_path}")
    print(json.dumps(res["evaluation"], indent=2))


def cmd_detect(args: argparse.Namespace) -> None:
    summary = run_wids_pipeline(
        source_type=args.source,
        input_path=args.input,
        max_rows=args.max_rows if args.source == "csv" else None,
        clear_existing=True,
    )
    print("[OK] Detection & persistence summary:")
    print(json.dumps(summary, indent=2))


def cmd_dashboard(args: argparse.Namespace) -> None:
    live = check_live_capture_support()
    print(f"[INFO] Live capture status: {live['message']}")
    print(f"[INFO] Starting Flask dashboard at http://{args.host}:{args.port}")
    app = create_app()
    app.run(host=args.host, port=args.port, debug=FLASK_DEBUG)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="WIDS Multi-Channel MITM Detection Framework CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Generate safe synthetic CSV & PCAP datasets.")
    p_gen.add_argument("--samples", type=int, default=1500)
    p_gen.set_defaults(func=cmd_generate)

    p_train = sub.add_parser("train", help="Preprocess dataset and train Random Forest model.")
    p_train.set_defaults(func=cmd_train)

    p_det = sub.add_parser("detect", help="Run full detection pipeline on CSV or PCAP.")
    p_det.add_argument("--source", choices=["csv", "pcap"], default="csv")
    p_det.add_argument("--input", type=str, default=None)
    p_det.add_argument("--max-rows", type=int, default=300)
    p_det.set_defaults(func=cmd_detect)

    p_dash = sub.add_parser("dashboard", help="Launch Flask monitoring dashboard.")
    p_dash.add_argument("--host", type=str, default=FLASK_HOST)
    p_dash.add_argument("--port", type=int, default=FLASK_PORT)
    p_dash.set_defaults(func=cmd_dashboard)

    p_all = sub.add_parser("run-all", help="Generate data, train model, run detection, and start dashboard.")
    p_all.add_argument("--samples", type=int, default=1500)
    p_all.add_argument("--source", choices=["csv", "pcap"], default="csv")
    p_all.add_argument("--max-rows", type=int, default=300)
    p_all.add_argument("--host", type=str, default=FLASK_HOST)
    p_all.add_argument("--port", type=int, default=FLASK_PORT)

    def _run_all(args: argparse.Namespace) -> None:
        cmd_generate(args)
        cmd_train(args)
        args.input = None
        cmd_detect(args)
        cmd_dashboard(args)

    p_all.set_defaults(func=_run_all)

    parsed = parser.parse_args()
    parsed.func(parsed)


if __name__ == "__main__":
    main()
