"""
Module 5B: Hybrid Detection and Classification (`src/detection_classifier.py`)

Combines:
1. Signature-based detection (`src/signature_detector.py`)
2. Random Forest ML classification (`src/ml_engine.py`)

Produces final packet classifications, confidence estimates, severity ratings,
and structured alert records while distinguishing suspicious indicators from
confirmed attacks.
"""

from __future__ import annotations

from typing import Any

import pandas as pd
from sklearn.pipeline import Pipeline

from config.settings import ML_SUSPICIOUS_PROB_THRESHOLD
from src.ml_engine import predict_traffic
from src.signature_detector import detect_signatures

_SEVERITY_ORDER = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _max_severity(sev1: str, sev2: str) -> str:
    return sev1 if _SEVERITY_ORDER.get(sev1, 0) >= _SEVERITY_ORDER.get(sev2, 0) else sev2


def run_hybrid_detection(
    cleaned_df: pd.DataFrame,
    model_pipeline: Pipeline | None = None,
    authorized_aps: dict[str, dict[str, Any]] | None = None,
    thresholds: dict[str, Any] | None = None,
    prob_threshold: float = ML_SUSPICIOUS_PROB_THRESHOLD,
) -> pd.DataFrame:
    """
    Combine independent Signature Detection and Random Forest ML outputs.

    If `model_pipeline` is None, runs signature-only mode cleanly while clearly
    labeling `detection_method` as `Signature-Based (ML Unavailable)`.
    """
    if cleaned_df.empty:
        return cleaned_df.copy()

    sig_df = detect_signatures(cleaned_df, authorized_aps=authorized_aps, thresholds=thresholds)

    if model_pipeline is not None:
        ml_df = predict_traffic(model_pipeline, cleaned_df, prob_threshold=prob_threshold)
    else:
        ml_df = pd.DataFrame(
            {
                "ml_prediction": 0,
                "ml_label": "Unavailable",
                "ml_probability": 0.0,
            },
            index=cleaned_df.index,
        )

    combined = pd.concat([cleaned_df.copy(), sig_df, ml_df], axis=1)

    final_classes: list[str] = []
    methods: list[str] = []
    severities: list[str] = []
    statuses: list[str] = []
    confidences: list[float] = []
    final_categories: list[str] = []

    for _, row in combined.iterrows():
        sig_hit = bool(row["signature_match"])
        ml_hit = int(row["ml_prediction"]) == 1
        ml_prob = float(row["ml_probability"])
        sig_sev = str(row["signature_severity"])
        sig_cat = str(row["signature_category"])
        subtype = str(row.get("frame_subtype", ""))

        if sig_hit and ml_hit:
            final_classes.append("Suspicious")
            methods.append("Hybrid (Signature + Random Forest)")
            severities.append(_max_severity(sig_sev, "High"))
            statuses.append("High-Confidence Suspicious Indicator")
            confidences.append(round(max(ml_prob, 0.85), 4))
            final_categories.append(sig_cat if sig_cat != "normal" else "ml_anomaly_indicator")
        elif sig_hit:
            final_classes.append("Suspicious")
            methods.append("Signature-Based" if model_pipeline is not None else "Signature-Based (ML Unavailable)")
            severities.append(sig_sev)
            statuses.append("Suspected Indicator (Signature Rule)")
            confidences.append(round(max(ml_prob, 0.75), 4))
            final_categories.append(sig_cat)
        elif ml_hit:
            final_classes.append("Suspicious")
            methods.append("Random Forest ML")
            ml_sev = "High" if ml_prob >= 0.85 else "Medium"
            severities.append(ml_sev)
            statuses.append("Suspected Indicator (ML Anomaly)")
            confidences.append(round(ml_prob, 4))
            if subtype in ("Deauthentication", "Disassociation"):
                final_categories.append("deauth_anomaly_indicator")
            elif subtype == "ARP":
                final_categories.append("arp_anomaly_indicator")
            else:
                final_categories.append("ml_anomaly_indicator")
        else:
            final_classes.append("Normal")
            methods.append("Normal Baseline")
            severities.append("None")
            statuses.append("Normal")
            confidences.append(round(1.0 - ml_prob, 4) if model_pipeline is not None else 1.0)
            final_categories.append("normal")

    combined["final_classification"] = final_classes
    combined["detection_method"] = methods
    combined["severity"] = severities
    combined["status"] = statuses
    combined["confidence"] = confidences
    combined["detected_category"] = final_categories
    return combined


def build_alerts_dataframe(detected_df: pd.DataFrame) -> pd.DataFrame:
    """Extract structured alert records for all rows classified as Suspicious."""
    if detected_df.empty or "final_classification" not in detected_df.columns:
        return pd.DataFrame(
            columns=[
                "alert_timestamp",
                "source_mac",
                "bssid",
                "channel",
                "detection_method",
                "signature_triggered",
                "activity_category",
                "classification",
                "confidence",
                "severity",
                "status",
                "description",
            ]
        )

    suspicious = detected_df[detected_df["final_classification"] == "Suspicious"]
    if suspicious.empty:
        return pd.DataFrame(
            columns=[
                "alert_timestamp",
                "source_mac",
                "bssid",
                "channel",
                "detection_method",
                "signature_triggered",
                "activity_category",
                "classification",
                "confidence",
                "severity",
                "status",
                "description",
            ]
        )

    alerts = []
    for _, row in suspicious.iterrows():
        sig_text = str(row.get("signature_triggered", "") or "")
        sig_reason = str(row.get("signature_reason", "") or "")
        ml_prob = float(row.get("ml_probability", 0.0) or 0.0)
        desc_parts = []
        if sig_text:
            desc_parts.append(f"Signature [{sig_text}]: {sig_reason}")
        if int(row.get("ml_prediction", 0)) == 1:
            desc_parts.append(f"Random Forest suspicious probability = {ml_prob:.2%}")
        if not desc_parts:
            desc_parts.append("Suspicious traffic pattern flagged")

        alerts.append(
            {
                "alert_timestamp": str(row.get("timestamp", "")),
                "source_mac": str(row.get("source_mac", "")),
                "bssid": str(row.get("bssid", "")),
                "channel": int(row.get("channel", 0) or 0),
                "detection_method": str(row.get("detection_method", "")),
                "signature_triggered": sig_text,
                "activity_category": str(row.get("detected_category", "suspicious")),
                "classification": str(row.get("final_classification", "Suspicious")),
                "confidence": float(row.get("confidence", 0.0)),
                "severity": str(row.get("severity", "Medium")),
                "status": str(row.get("status", "Suspected Indicator")),
                "description": " | ".join(desc_parts),
            }
        )

    return pd.DataFrame(alerts)
