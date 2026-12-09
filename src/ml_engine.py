"""
Module 4: Machine Learning Engine (`src/ml_engine.py`)

Responsibilities:
- Train a scikit-learn RandomForestClassifier on preprocessed labelled traffic data.
- Prevent data leakage by fitting preprocessing transforms only on the training split.
- Predict Normal (0) vs Suspicious (1) traffic classes along with confidence probabilities.
- Compute and persist accuracy, precision, recall, F1-score, confusion matrix, and feature importances.
- Save and load the trained model artifact cleanly via `joblib`.

Important Note:
- Evaluation metrics on synthetic data reflect controlled simulation patterns and must be
  clearly distinguished from real-world Wi-Fi deployment performance.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline

from config.settings import (
    DEFAULT_EVALUATION_PATH,
    DEFAULT_MODEL_PATH,
    ML_MAX_DEPTH,
    ML_N_ESTIMATORS,
    ML_SUSPICIOUS_PROB_THRESHOLD,
    ML_TEST_SIZE,
    RANDOM_SEED,
)
from src.preprocessing import (
    MODEL_FEATURE_COLUMNS,
    build_preprocessor,
    prepare_train_test_splits,
)


def train_random_forest(
    cleaned_df: pd.DataFrame,
    target_col: str = "label",
    test_size: float = ML_TEST_SIZE,
    n_estimators: int = ML_N_ESTIMATORS,
    max_depth: int = ML_MAX_DEPTH,
    random_state: int = RANDOM_SEED,
    dataset_source: str = "synthetic_wids_dataset",
    is_synthetic: bool = True,
) -> dict[str, Any]:
    """
    Train and evaluate a Random Forest classifier using leak-free train/test splitting.

    Returns a dictionary containing the fitted sklearn Pipeline (`model_pipeline`) and
    an `evaluation` dictionary with metrics and feature importances.
    """
    splits = prepare_train_test_splits(
        cleaned_df,
        target_col=target_col,
        test_size=test_size,
        random_state=random_state,
    )

    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        random_state=random_state,
        class_weight="balanced",
        n_jobs=-1,
    )

    # Fit on already-preprocessed X_train (preprocessor was fit strictly on X_train_raw)
    clf.fit(splits["X_train"], splits["y_train"])

    y_pred = clf.predict(splits["X_test"])
    y_prob = clf.predict_proba(splits["X_test"])[:, 1]
    y_test = splits["y_test"]

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

    feature_names = splits["feature_names"]
    importances = [
        {"feature": name.replace("num__", "").replace("cat__", ""), "importance": round(float(val), 4)}
        for name, val in zip(feature_names, clf.feature_importances_)
    ]
    importances.sort(key=lambda x: x["importance"], reverse=True)

    # Wrap preprocessor + trained classifier into a single Pipeline for safe inference
    model_pipeline = Pipeline(
        steps=[
            ("preprocessor", splits["preprocessor"]),
            ("classifier", clf),
        ]
    )

    evaluation = {
        "model_name": "RandomForestClassifier",
        "dataset_source": dataset_source,
        "is_synthetic": bool(is_synthetic),
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision_score": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall_score": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "confusion_matrix": cm.tolist(),
        "feature_importances": importances[:12],
        "train_samples": int(len(splits["y_train"])),
        "test_samples": int(len(splits["y_test"])),
        "mean_suspicious_probability_test": round(float(np.mean(y_prob)), 4),
        "evaluated_at": datetime.now(tz=timezone.utc).isoformat(),
        "notes": (
            "Evaluated on held-out synthetic test split (20%). Synthetic metrics demonstrate "
            "pipeline behavior and do not represent real-world wireless attack accuracy."
            if is_synthetic
            else "Evaluated on held-out test split of external labelled dataset."
        ),
    }

    return {
        "model_pipeline": model_pipeline,
        "evaluation": evaluation,
        "y_test": y_test.tolist(),
        "y_pred": y_pred.tolist(),
        "y_prob": y_prob.tolist(),
    }


def save_model_and_evaluation(
    model_pipeline: Pipeline,
    evaluation: dict[str, Any],
    model_path: str | Path = DEFAULT_MODEL_PATH,
    evaluation_path: str | Path = DEFAULT_EVALUATION_PATH,
) -> tuple[Path, Path]:
    """Persist trained model pipeline (joblib) and evaluation metrics (JSON)."""
    m_path = Path(model_path)
    e_path = Path(evaluation_path)
    m_path.parent.mkdir(parents=True, exist_ok=True)
    e_path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(model_pipeline, m_path)
    e_path.write_text(json.dumps(evaluation, indent=2), encoding="utf-8")
    return m_path, e_path


def load_trained_model(model_path: str | Path = DEFAULT_MODEL_PATH) -> Pipeline:
    """Load a previously saved Random Forest Pipeline from disk."""
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(
            f"Trained model not found at {path}. Run `python scripts/train_model.py` first."
        )
    return joblib.load(path)


def load_evaluation_report(evaluation_path: str | Path = DEFAULT_EVALUATION_PATH) -> dict[str, Any] | None:
    """Load saved JSON evaluation report if available."""
    path = Path(evaluation_path)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def predict_traffic(
    model_pipeline: Pipeline,
    cleaned_df: pd.DataFrame,
    prob_threshold: float = ML_SUSPICIOUS_PROB_THRESHOLD,
) -> pd.DataFrame:
    """
    Run Random Forest predictions on cleaned traffic DataFrame.

    Returns a DataFrame with columns `ml_prediction` (0 or 1), `ml_label` ("Normal" or "Suspicious"),
    and `ml_probability` (probability of class 1).
    """
    if cleaned_df.empty:
        return pd.DataFrame(columns=["ml_prediction", "ml_label", "ml_probability"])

    features = cleaned_df.copy()
    for col in MODEL_FEATURE_COLUMNS:
        if col not in features.columns:
            features[col] = 0 if col not in ("frame_type", "frame_subtype") else "Unknown"

    X_input = features[MODEL_FEATURE_COLUMNS]
    probs = model_pipeline.predict_proba(X_input)[:, 1]
    preds = (probs >= prob_threshold).astype(int)
    labels = np.where(preds == 1, "Suspicious", "Normal")

    return pd.DataFrame(
        {
            "ml_prediction": preds,
            "ml_label": labels,
            "ml_probability": np.round(probs, 4),
        },
        index=cleaned_df.index,
    )
