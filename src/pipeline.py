"""
End-to-End WIDS Pipeline Orchestrator (`src/pipeline.py`)

Connects all 6 modules:
1. Data Collection (`src/data_collection.py`)
2. Traffic Preprocessing (`src/preprocessing.py`)
3. Node Categorization (`src/node_categorization.py`)
4. Random Forest ML Engine (`src/ml_engine.py`)
5. Signature + Hybrid Detection (`src/signature_detector.py`, `src/detection_classifier.py`)
6. Persistence & Charts (`src/database.py`, `src/visualization.py`)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from config.settings import (
    CHARTS_DIR,
    DEFAULT_EVALUATION_PATH,
    DEFAULT_MODEL_PATH,
    DEFAULT_PROCESSED_CSV,
    DEFAULT_SYNTHETIC_CSV,
    DEFAULT_SYNTHETIC_PCAP,
)
from src.data_collection import (
    generate_synthetic_dataset,
    generate_synthetic_pcap,
    load_csv_dataset,
    load_pcap_file,
)
from src.database import WIDSStorage
from src.detection_classifier import build_alerts_dataframe, run_hybrid_detection
from src.ml_engine import (
    load_evaluation_report,
    load_trained_model,
    save_model_and_evaluation,
    train_random_forest,
)
from src.node_categorization import categorize_nodes
from src.preprocessing import clean_traffic_dataframe, save_processed_dataset
from src.visualization import generate_dashboard_charts


def ensure_trained_model(
    model_path: Path = DEFAULT_MODEL_PATH,
    eval_path: Path = DEFAULT_EVALUATION_PATH,
    dataset_path: Path = DEFAULT_SYNTHETIC_CSV,
) -> tuple[Any, dict[str, Any]]:
    """Load the Random Forest model and evaluation report, training if missing."""
    if model_path.exists() and eval_path.exists():
        model = load_trained_model(model_path)
        evaluation = load_evaluation_report(eval_path) or {}
        return model, evaluation

    if dataset_path.exists():
        raw_df = load_csv_dataset(dataset_path, data_source_label="synthetic_csv")
    else:
        raw_df = generate_synthetic_dataset(output_csv=dataset_path)

    cleaned_df = clean_traffic_dataframe(raw_df)
    save_processed_dataset(cleaned_df, DEFAULT_PROCESSED_CSV)
    train_res = train_random_forest(
        cleaned_df,
        dataset_source=dataset_path.name,
        is_synthetic=True,
    )
    save_model_and_evaluation(
        train_res["model_pipeline"],
        train_res["evaluation"],
        model_path=model_path,
        evaluation_path=eval_path,
    )
    return train_res["model_pipeline"], train_res["evaluation"]


def run_wids_pipeline(
    source_type: str = "csv",
    input_path: str | Path | None = None,
    storage: WIDSStorage | None = None,
    max_rows: int | None = None,
    clear_existing: bool = True,
    charts_dir: Path = CHARTS_DIR,
) -> dict[str, Any]:
    """
    Execute the complete WIDS workflow from traffic ingestion to database & charts.

    Args:
        source_type: "csv" or "pcap".
        input_path: Optional path to CSV or PCAP file. Falls back to safe synthetic fixtures.
        storage: Optional WIDSStorage instance.
        max_rows: Optional row cap (e.g. for fast dashboard demos).
        clear_existing: Whether to replace prior traffic/alerts/nodes for clean demo runs.
        charts_dir: Output folder for Matplotlib/Seaborn PNG charts.
    """
    db = storage or WIDSStorage()
    db.initialize_schema()

    model_pipeline, evaluation = ensure_trained_model()

    if source_type == "pcap":
        target = Path(input_path) if input_path else DEFAULT_SYNTHETIC_PCAP
        if not target.exists():
            generate_synthetic_pcap(output_pcap=target)
        raw_df = load_pcap_file(target)
    elif source_type == "csv":
        target = Path(input_path) if input_path else DEFAULT_SYNTHETIC_CSV
        if not target.exists():
            generate_synthetic_dataset(output_csv=target)
        raw_df = load_csv_dataset(target, data_source_label="synthetic_csv")
    else:
        raise ValueError(f"Unsupported source_type '{source_type}'. Choose 'csv' or 'pcap'.")

    if max_rows is not None and len(raw_df) > max_rows:
        raw_df = raw_df.head(max_rows).copy()

    # Module 2: Preprocess
    cleaned_df = clean_traffic_dataframe(raw_df)
    save_processed_dataset(cleaned_df, DEFAULT_PROCESSED_CSV)

    # Module 3: Node Categorization
    nodes_df = categorize_nodes(cleaned_df)

    # Module 5: Signature + Random Forest Hybrid Detection
    detected_df = run_hybrid_detection(cleaned_df, model_pipeline=model_pipeline)
    alerts_df = build_alerts_dataframe(detected_df)

    # Persist to Database (MySQL or SQLite fallback)
    if clear_existing:
        db.clear_operational_tables()

    saved_packets = db.save_traffic_records(detected_df)
    saved_alerts = db.save_alerts(alerts_df)
    saved_nodes = db.save_nodes(nodes_df)
    if evaluation:
        db.save_model_evaluation(evaluation)

    # Generate visual analytics for Module 6 Dashboard
    channel_stats = db.get_channel_stats()
    category_breakdown = db.get_category_breakdown()
    latest_eval = db.get_latest_evaluation() or evaluation
    charts = generate_dashboard_charts(
        channel_stats=channel_stats,
        category_breakdown=category_breakdown,
        evaluation=latest_eval,
        charts_dir=charts_dir,
    )

    summary = db.get_summary_stats()
    summary.update(
        {
            "source_type": source_type,
            "input_path": str(target),
            "saved_packets": saved_packets,
            "saved_alerts": saved_alerts,
            "saved_nodes": saved_nodes,
            "charts": charts,
        }
    )
    return summary
