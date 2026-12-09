"""Unit tests for Module 5B (Hybrid Detection) and Database storage."""

from __future__ import annotations

from src.data_collection import generate_synthetic_dataset
from src.database import WIDSStorage
from src.detection_classifier import build_alerts_dataframe, run_hybrid_detection
from src.ml_engine import train_random_forest
from src.node_categorization import categorize_nodes
from src.preprocessing import clean_traffic_dataframe


def test_hybrid_detection_and_database_storage(tmp_path) -> None:
    raw = generate_synthetic_dataset(n_samples=200, seed=42, output_csv=None)
    cleaned = clean_traffic_dataframe(raw)
    train_res = train_random_forest(cleaned, n_estimators=20, max_depth=8, random_state=42)

    detected = run_hybrid_detection(cleaned.head(50), model_pipeline=train_res["model_pipeline"])
    assert len(detected) == 50
    assert "final_classification" in detected.columns
    assert "detection_method" in detected.columns
    assert "confidence" in detected.columns

    alerts = build_alerts_dataframe(detected)
    assert not alerts.empty
    assert (alerts["classification"] == "Suspicious").all()

    nodes = categorize_nodes(cleaned.head(50))

    db_path = tmp_path / "test_wids.db"
    storage = WIDSStorage(backend="sqlite", sqlite_path=db_path)
    storage.initialize_schema()
    storage.save_traffic_records(detected)
    storage.save_alerts(alerts)
    storage.save_nodes(nodes)
    storage.save_model_evaluation(train_res["evaluation"])

    stats = storage.get_summary_stats()
    assert stats["active_backend"] == "sqlite"
    assert stats["total_packets"] == 50
    assert stats["total_alerts"] == len(alerts)
    assert stats["total_nodes"] == len(nodes)
    assert storage.get_latest_evaluation() is not None
