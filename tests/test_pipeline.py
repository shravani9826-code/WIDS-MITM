"""Integration tests for complete WIDS pipeline and Flask dashboard routes."""

from __future__ import annotations

from dashboard.app import create_app
from src.data_collection import generate_synthetic_dataset, generate_synthetic_pcap
from src.database import WIDSStorage
from src.pipeline import run_wids_pipeline


def test_full_csv_and_pcap_pipeline_and_dashboard_routes(tmp_path) -> None:
    csv_path = tmp_path / "syn.csv"
    pcap_path = tmp_path / "syn.pcap"
    db_path = tmp_path / "pipeline_test.db"
    charts_dir = tmp_path / "charts"

    generate_synthetic_dataset(n_samples=200, seed=42, output_csv=csv_path)
    generate_synthetic_pcap(output_pcap=pcap_path, seed=42)

    storage = WIDSStorage(backend="sqlite", sqlite_path=db_path)

    # 1. Run end-to-end CSV pipeline
    csv_summary = run_wids_pipeline(
        source_type="csv",
        input_path=csv_path,
        storage=storage,
        max_rows=100,
        clear_existing=True,
        charts_dir=charts_dir,
    )
    assert csv_summary["total_packets"] == 100
    assert csv_summary["suspicious_packets"] > 0
    assert csv_summary["total_alerts"] == csv_summary["suspicious_packets"]
    assert (charts_dir / "channel_traffic.png").exists()
    assert (charts_dir / "confusion_matrix.png").exists()

    # 2. Run end-to-end PCAP pipeline
    pcap_summary = run_wids_pipeline(
        source_type="pcap",
        input_path=pcap_path,
        storage=storage,
        clear_existing=True,
        charts_dir=charts_dir,
    )
    assert pcap_summary["total_packets"] == 63
    assert pcap_summary["total_alerts"] > 0
    assert pcap_summary["rogue_nodes"] >= 1

    # 3. Test Flask dashboard routes & API endpoints
    app = create_app(storage=storage)
    client = app.test_client()

    for route in ("/", "/traffic", "/alerts", "/nodes", "/model", "/about"):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"

    api_sum = client.get("/api/summary")
    assert api_sum.status_code == 200
    payload = api_sum.get_json()
    assert payload["summary"]["total_packets"] == 63

    api_alerts = client.get("/api/alerts")
    assert api_alerts.status_code == 200
    assert len(api_alerts.get_json()["alerts"]) > 0
