"""
Module 6: Incident Response and Monitoring Dashboard (`dashboard/app.py`)

Flask web application providing:
- Home overview (metrics, channel stats, recent alerts, Matplotlib/Seaborn charts)
- Traffic monitoring table
- Security alerts & detection details
- Wireless node categorization view
- Random Forest evaluation metrics & confusion matrix
- Project documentation & ethical/hardware limitations page
- Safe demo pipeline execution triggers (CSV / PCAP)
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    AUTHORIZED_APS,
    CHARTS_DIR,
    FLASK_DEBUG,
    FLASK_HOST,
    FLASK_PORT,
    SIGNATURE_THRESHOLDS,
)
from src.data_collection import check_live_capture_support
from src.database import WIDSStorage
from src.ml_engine import load_evaluation_report
from src.node_categorization import CATEGORIZATION_LIMITATIONS
from src.pipeline import run_wids_pipeline
from src.signature_detector import SIGNATURE_CATALOG


def create_app(storage: WIDSStorage | None = None) -> Flask:
    """Create and configure the Flask WIDS Monitoring Dashboard application."""
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.secret_key = os.environ.get("FLASK_SECRET_KEY", "wids-college-mini-project-dev")

    db = storage or WIDSStorage()
    db.initialize_schema()

    def _common_context() -> dict:
        summary = db.get_summary_stats()
        return {
            "summary": summary,
            "cache_bust": int(time.time()),
            "live_status": check_live_capture_support(),
        }

    @app.route("/")
    def index():
        ctx = _common_context()
        ctx["channel_stats"] = db.get_channel_stats()
        ctx["category_breakdown"] = db.get_category_breakdown()
        ctx["recent_alerts"] = db.get_alerts(limit=10)
        ctx["evaluation"] = db.get_latest_evaluation() or load_evaluation_report()
        ctx["charts_available"] = {
            "channel_traffic": (CHARTS_DIR / "channel_traffic.png").exists(),
            "activity_categories": (CHARTS_DIR / "activity_categories.png").exists(),
        }
        return render_template("index.html", **ctx)

    @app.route("/traffic")
    def traffic():
        ctx = _common_context()
        ctx["records"] = db.get_traffic_records(limit=250)
        ctx["channel_stats"] = db.get_channel_stats()
        return render_template("traffic.html", **ctx)

    @app.route("/alerts")
    def alerts():
        ctx = _common_context()
        ctx["alerts"] = db.get_alerts(limit=250)
        ctx["category_breakdown"] = db.get_category_breakdown()
        ctx["signature_catalog"] = SIGNATURE_CATALOG
        return render_template("alerts.html", **ctx)

    @app.route("/nodes")
    def nodes():
        ctx = _common_context()
        ctx["nodes"] = db.get_nodes()
        ctx["authorized_aps"] = AUTHORIZED_APS
        ctx["limitations"] = CATEGORIZATION_LIMITATIONS
        return render_template("nodes.html", **ctx)

    @app.route("/model")
    def model_performance():
        ctx = _common_context()
        ctx["evaluation"] = db.get_latest_evaluation() or load_evaluation_report()
        ctx["charts_available"] = {
            "confusion_matrix": (CHARTS_DIR / "confusion_matrix.png").exists(),
            "feature_importance": (CHARTS_DIR / "feature_importance.png").exists(),
        }
        return render_template("model.html", **ctx)

    @app.route("/about")
    def about():
        ctx = _common_context()
        ctx["signature_catalog"] = SIGNATURE_CATALOG
        ctx["thresholds"] = SIGNATURE_THRESHOLDS
        return render_template("about.html", **ctx)

    @app.route("/run-demo", methods=["POST"])
    def trigger_demo():
        source_type = request.form.get("source_type", "csv")
        if source_type not in ("csv", "pcap"):
            source_type = "csv"
        max_rows = 300 if source_type == "csv" else None
        run_wids_pipeline(
            source_type=source_type,
            storage=db,
            max_rows=max_rows,
            clear_existing=True,
        )
        return redirect(url_for("index"))

    @app.route("/api/summary")
    def api_summary():
        return jsonify(
            {
                "summary": db.get_summary_stats(),
                "channel_stats": db.get_channel_stats(),
                "category_breakdown": db.get_category_breakdown(),
            }
        )

    @app.route("/api/alerts")
    def api_alerts():
        return jsonify({"alerts": db.get_alerts(limit=100)})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
