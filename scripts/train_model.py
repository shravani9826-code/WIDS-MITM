"""
Script to preprocess the labelled dataset and train the Random Forest model.

Usage:
    python scripts/train_model.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    DEFAULT_EVALUATION_PATH,
    DEFAULT_MODEL_PATH,
    DEFAULT_PROCESSED_CSV,
    DEFAULT_SYNTHETIC_CSV,
)
from src.data_collection import generate_synthetic_dataset, load_csv_dataset
from src.ml_engine import save_model_and_evaluation, train_random_forest
from src.preprocessing import clean_traffic_dataframe, save_processed_dataset


def main() -> None:
    parser = argparse.ArgumentParser(description="Train WIDS Random Forest classifier.")
    parser.add_argument(
        "--dataset",
        type=str,
        default=str(DEFAULT_SYNTHETIC_CSV),
        help="Path to labelled CSV dataset.",
    )
    parser.add_argument(
        "--external",
        action="store_true",
        help="Set if using an external real-world CSV instead of synthetic data.",
    )
    args = parser.parse_args()

    dataset_path = Path(args.dataset)
    if not dataset_path.exists():
        print(f"[INFO] Dataset not found at {dataset_path}; generating default synthetic dataset...")
        raw_df = generate_synthetic_dataset(output_csv=dataset_path)
    else:
        raw_df = load_csv_dataset(
            dataset_path,
            data_source_label="external_csv" if args.external else "synthetic_csv",
        )

    cleaned_df = clean_traffic_dataframe(raw_df)
    save_processed_dataset(cleaned_df, DEFAULT_PROCESSED_CSV)

    result = train_random_forest(
        cleaned_df,
        dataset_source=dataset_path.name,
        is_synthetic=not args.external,
    )
    model_path, eval_path = save_model_and_evaluation(
        result["model_pipeline"],
        result["evaluation"],
        model_path=DEFAULT_MODEL_PATH,
        evaluation_path=DEFAULT_EVALUATION_PATH,
    )

    ev = result["evaluation"]
    print(f"[OK] Model saved to: {model_path}")
    print(f"[OK] Evaluation saved to: {eval_path}")
    print(f"     Accuracy : {ev['accuracy']:.4f}")
    print(f"     Precision: {ev['precision_score']:.4f}")
    print(f"     Recall   : {ev['recall_score']:.4f}")
    print(f"     F1-Score : {ev['f1_score']:.4f}")
    print(f"     Confusion Matrix: {ev['confusion_matrix']}")
    print(f"     Note: {ev['notes']}")


if __name__ == "__main__":
    main()
