"""Unit tests for Module 4: Machine Learning Engine."""

from __future__ import annotations

from src.data_collection import generate_synthetic_dataset
from src.ml_engine import (
    load_trained_model,
    predict_traffic,
    save_model_and_evaluation,
    train_random_forest,
)
from src.preprocessing import clean_traffic_dataframe


def test_random_forest_train_save_load_and_predict(tmp_path) -> None:
    raw = generate_synthetic_dataset(n_samples=300, seed=42, output_csv=None)
    cleaned = clean_traffic_dataframe(raw)

    result = train_random_forest(cleaned, n_estimators=25, max_depth=8, random_state=42)
    ev = result["evaluation"]
    assert 0.0 <= ev["accuracy"] <= 1.0
    assert 0.0 <= ev["precision_score"] <= 1.0
    assert 0.0 <= ev["recall_score"] <= 1.0
    assert 0.0 <= ev["f1_score"] <= 1.0
    assert len(ev["confusion_matrix"]) == 2
    assert ev["is_synthetic"] is True

    model_file = tmp_path / "rf.joblib"
    eval_file = tmp_path / "eval.json"
    save_model_and_evaluation(result["model_pipeline"], ev, model_file, eval_file)
    assert model_file.exists()
    assert eval_file.exists()

    loaded = load_trained_model(model_file)
    preds = predict_traffic(loaded, cleaned.head(20))
    assert len(preds) == 20
    assert set(preds["ml_label"]).issubset({"Normal", "Suspicious"})
    assert ((preds["ml_probability"] >= 0.0) & (preds["ml_probability"] <= 1.0)).all()
