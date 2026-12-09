"""
Database Storage Layer (`src/database.py`)

Responsibilities:
- Persist processed traffic records, detection alerts, categorized wireless nodes,
  and Random Forest evaluation metrics.
- Primary database: MySQL 8.0 via `mysql-connector-python`, configured via environment variables.
- Automatic fallback: SQLite (`database/wids_local.db`) if MySQL is unavailable or unconfigured,
  while clearly exposing which database backend is currently active.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import mysql.connector
from mysql.connector import Error as MySQLError
import pandas as pd

from config.settings import DB_BACKEND, MYSQL_CONFIG, SQLITE_DB_PATH


class WIDSStorage:
    """Unified MySQL + SQLite storage wrapper for the WIDS framework."""

    def __init__(
        self,
        backend: str = DB_BACKEND,
        mysql_config: dict[str, Any] | None = None,
        sqlite_path: str | Path = SQLITE_DB_PATH,
    ) -> None:
        self.requested_backend = backend.lower()
        self.mysql_config = dict(mysql_config or MYSQL_CONFIG)
        self.sqlite_path = Path(sqlite_path)
        self.active_backend: str = "sqlite"
        self.backend_detail: str = ""
        self._resolve_backend()

    def _can_connect_mysql(self) -> tuple[bool, str]:
        try:
            conn_cfg = {k: v for k, v in self.mysql_config.items() if k != "database"}
            conn_cfg["connection_timeout"] = 3
            conn = mysql.connector.connect(**conn_cfg)
            conn.close()
            return True, f"MySQL {self.mysql_config['host']}:{self.mysql_config['port']}/{self.mysql_config['database']}"
        except MySQLError as exc:
            return False, str(exc)

    def _resolve_backend(self) -> None:
        if self.requested_backend == "sqlite":
            self.active_backend = "sqlite"
            self.backend_detail = f"SQLite ({self.sqlite_path})"
            return

        ok, info = self._can_connect_mysql()
        if ok:
            self.active_backend = "mysql"
            self.backend_detail = info
        elif self.requested_backend == "mysql":
            raise ConnectionError(f"MySQL backend requested explicitly but failed: {info}")
        else:
            self.active_backend = "sqlite"
            self.backend_detail = f"SQLite fallback ({self.sqlite_path}) [MySQL unavailable: {info}]"

    def _get_connection(self) -> Any:
        if self.active_backend == "mysql":
            # Ensure target database exists before connecting to it
            base_cfg = {k: v for k, v in self.mysql_config.items() if k != "database"}
            base_conn = mysql.connector.connect(**base_cfg)
            cur = base_conn.cursor()
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{self.mysql_config['database']}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            cur.close()
            base_conn.close()
            return mysql.connector.connect(**self.mysql_config)

        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.sqlite_path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize_schema(self) -> None:
        """Create required WIDS tables if they do not already exist."""
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            auto_inc = "INT AUTO_INCREMENT PRIMARY KEY" if self.active_backend == "mysql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
            text_type = "TEXT"
            mac_pk = "VARCHAR(32) PRIMARY KEY" if self.active_backend == "mysql" else "TEXT PRIMARY KEY"

            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS traffic_records (
                    id {auto_inc},
                    packet_timestamp VARCHAR(64) NOT NULL,
                    source_mac VARCHAR(32) NOT NULL,
                    destination_mac VARCHAR(32) NOT NULL,
                    bssid VARCHAR(32) NOT NULL,
                    ssid VARCHAR(128) DEFAULT '',
                    frame_type VARCHAR(32) NOT NULL,
                    frame_subtype VARCHAR(64) NOT NULL,
                    channel INT NOT NULL,
                    signal_dbm DOUBLE NULL,
                    packet_size INT NOT NULL,
                    is_protected INT NOT NULL DEFAULT 1,
                    final_classification VARCHAR(32) NOT NULL,
                    detection_method VARCHAR(64) NOT NULL,
                    ml_probability DOUBLE NULL
                )
                """
            )

            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS detection_alerts (
                    id {auto_inc},
                    alert_timestamp VARCHAR(64) NOT NULL,
                    source_mac VARCHAR(32) NOT NULL,
                    bssid VARCHAR(32) NOT NULL,
                    channel INT NOT NULL,
                    detection_method VARCHAR(64) NOT NULL,
                    signature_triggered VARCHAR(128) NULL,
                    activity_category VARCHAR(64) NOT NULL,
                    classification VARCHAR(32) NOT NULL,
                    confidence DOUBLE NULL,
                    severity VARCHAR(16) NOT NULL,
                    status VARCHAR(64) NOT NULL,
                    description {text_type} NOT NULL
                )
                """
            )

            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS wireless_nodes (
                    mac_address {mac_pk},
                    node_category VARCHAR(32) NOT NULL,
                    associated_bssid VARCHAR(32) DEFAULT '',
                    ssid VARCHAR(128) DEFAULT '',
                    channels_seen VARCHAR(128) NOT NULL,
                    packet_count INT NOT NULL DEFAULT 0,
                    avg_signal_dbm DOUBLE NULL,
                    reason {text_type} NOT NULL,
                    first_seen VARCHAR(64) NOT NULL,
                    last_seen VARCHAR(64) NOT NULL
                )
                """
            )

            cur.execute(
                f"""
                CREATE TABLE IF NOT EXISTS model_evaluations (
                    id {auto_inc},
                    model_name VARCHAR(64) NOT NULL,
                    dataset_source VARCHAR(128) NOT NULL,
                    is_synthetic INT NOT NULL DEFAULT 1,
                    accuracy DOUBLE NOT NULL,
                    precision_score DOUBLE NOT NULL,
                    recall_score DOUBLE NOT NULL,
                    f1_score DOUBLE NOT NULL,
                    confusion_matrix_json {text_type} NOT NULL,
                    feature_importances_json {text_type} NULL,
                    train_samples INT NOT NULL,
                    test_samples INT NOT NULL,
                    evaluated_at VARCHAR(64) NOT NULL,
                    notes {text_type} NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _ph(self) -> str:
        return "%s" if self.active_backend == "mysql" else "?"

    def clear_operational_tables(self) -> None:
        """Clear traffic, alert, and node tables before saving a fresh demo run."""
        self.initialize_schema()
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            for table in ("traffic_records", "detection_alerts", "wireless_nodes"):
                cur.execute(f"DELETE FROM {table}")
            conn.commit()
        finally:
            conn.close()

    def save_traffic_records(self, df: pd.DataFrame) -> int:
        """Persist processed and classified traffic records."""
        if df.empty:
            return 0
        self.initialize_schema()
        ph = self._ph()
        sql = (
            "INSERT INTO traffic_records "
            "(packet_timestamp, source_mac, destination_mac, bssid, ssid, frame_type, "
            "frame_subtype, channel, signal_dbm, packet_size, is_protected, "
            "final_classification, detection_method, ml_probability) "
            f"VALUES ({', '.join([ph] * 14)})"
        )
        rows = [
            (
                str(r.get("timestamp", "")),
                str(r.get("source_mac", "")),
                str(r.get("destination_mac", "")),
                str(r.get("bssid", "")),
                str(r.get("ssid", "")),
                str(r.get("frame_type", "")),
                str(r.get("frame_subtype", "")),
                int(r.get("channel", 0) or 0),
                None if pd.isna(r.get("signal_dbm")) else float(r.get("signal_dbm")),
                int(r.get("packet_size", 0) or 0),
                int(r.get("is_protected", 0) or 0),
                str(r.get("final_classification", "Normal")),
                str(r.get("detection_method", "Normal Baseline")),
                None if pd.isna(r.get("ml_probability")) else float(r.get("ml_probability")),
            )
            for _, r in df.iterrows()
        ]
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            cur.executemany(sql, rows)
            conn.commit()
            return len(rows)
        finally:
            conn.close()

    def save_alerts(self, alerts_df: pd.DataFrame) -> int:
        """Persist generated security alerts."""
        if alerts_df.empty:
            return 0
        self.initialize_schema()
        ph = self._ph()
        sql = (
            "INSERT INTO detection_alerts "
            "(alert_timestamp, source_mac, bssid, channel, detection_method, "
            "signature_triggered, activity_category, classification, confidence, "
            "severity, status, description) "
            f"VALUES ({', '.join([ph] * 12)})"
        )
        rows = [
            (
                str(r.get("alert_timestamp", "")),
                str(r.get("source_mac", "")),
                str(r.get("bssid", "")),
                int(r.get("channel", 0) or 0),
                str(r.get("detection_method", "")),
                str(r.get("signature_triggered", "")),
                str(r.get("activity_category", "")),
                str(r.get("classification", "Suspicious")),
                float(r.get("confidence", 0.0) or 0.0),
                str(r.get("severity", "Medium")),
                str(r.get("status", "Suspected Indicator")),
                str(r.get("description", "")),
            )
            for _, r in alerts_df.iterrows()
        ]
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            cur.executemany(sql, rows)
            conn.commit()
            return len(rows)
        finally:
            conn.close()

    def save_nodes(self, nodes_df: pd.DataFrame) -> int:
        """Upsert categorized wireless nodes."""
        if nodes_df.empty:
            return 0
        self.initialize_schema()
        ph = self._ph()
        if self.active_backend == "mysql":
            sql = (
                "INSERT INTO wireless_nodes "
                "(mac_address, node_category, associated_bssid, ssid, channels_seen, "
                "packet_count, avg_signal_dbm, reason, first_seen, last_seen) "
                f"VALUES ({', '.join([ph] * 10)}) "
                "ON DUPLICATE KEY UPDATE "
                "node_category=VALUES(node_category), associated_bssid=VALUES(associated_bssid), "
                "ssid=VALUES(ssid), channels_seen=VALUES(channels_seen), "
                "packet_count=VALUES(packet_count), avg_signal_dbm=VALUES(avg_signal_dbm), "
                "reason=VALUES(reason), last_seen=VALUES(last_seen)"
            )
        else:
            sql = (
                "INSERT OR REPLACE INTO wireless_nodes "
                "(mac_address, node_category, associated_bssid, ssid, channels_seen, "
                "packet_count, avg_signal_dbm, reason, first_seen, last_seen) "
                f"VALUES ({', '.join([ph] * 10)})"
            )
        rows = [
            (
                str(r.get("mac_address", "")),
                str(r.get("node_category", "Client")),
                str(r.get("associated_bssid", "")),
                str(r.get("ssid", "")),
                str(r.get("channels_seen", "0")),
                int(r.get("packet_count", 0) or 0),
                None if pd.isna(r.get("avg_signal_dbm")) else float(r.get("avg_signal_dbm")),
                str(r.get("reason", "")),
                str(r.get("first_seen", "")),
                str(r.get("last_seen", "")),
            )
            for _, r in nodes_df.iterrows()
        ]
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            cur.executemany(sql, rows)
            conn.commit()
            return len(rows)
        finally:
            conn.close()

    def save_model_evaluation(self, evaluation: dict[str, Any]) -> None:
        """Save Random Forest evaluation metrics into the database."""
        self.initialize_schema()
        ph = self._ph()
        sql = (
            "INSERT INTO model_evaluations "
            "(model_name, dataset_source, is_synthetic, accuracy, precision_score, "
            "recall_score, f1_score, confusion_matrix_json, feature_importances_json, "
            "train_samples, test_samples, evaluated_at, notes) "
            f"VALUES ({', '.join([ph] * 13)})"
        )
        row = (
            str(evaluation.get("model_name", "RandomForestClassifier")),
            str(evaluation.get("dataset_source", "synthetic")),
            1 if evaluation.get("is_synthetic", True) else 0,
            float(evaluation.get("accuracy", 0.0)),
            float(evaluation.get("precision_score", 0.0)),
            float(evaluation.get("recall_score", 0.0)),
            float(evaluation.get("f1_score", 0.0)),
            json.dumps(evaluation.get("confusion_matrix", [])),
            json.dumps(evaluation.get("feature_importances", [])),
            int(evaluation.get("train_samples", 0)),
            int(evaluation.get("test_samples", 0)),
            str(evaluation.get("evaluated_at", "")),
            str(evaluation.get("notes", "")),
        )
        conn = self._get_connection()
        try:
            cur = conn.cursor()
            cur.execute(sql, row)
            conn.commit()
        finally:
            conn.close()

    def _query_dicts(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        self.initialize_schema()
        conn = self._get_connection()
        try:
            if self.active_backend == "mysql":
                cur = conn.cursor(dictionary=True)
                cur.execute(sql, params)
                return list(cur.fetchall())
            cur = conn.cursor()
            cur.execute(sql, params)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
        finally:
            conn.close()

    def get_summary_stats(self) -> dict[str, Any]:
        """Return aggregate dashboard counts."""
        total_row = self._query_dicts("SELECT COUNT(*) AS cnt FROM traffic_records")[0]
        normal_row = self._query_dicts(
            "SELECT COUNT(*) AS cnt FROM traffic_records WHERE final_classification = 'Normal'"
        )[0]
        suspicious_row = self._query_dicts(
            "SELECT COUNT(*) AS cnt FROM traffic_records WHERE final_classification = 'Suspicious'"
        )[0]
        alerts_row = self._query_dicts("SELECT COUNT(*) AS cnt FROM detection_alerts")[0]
        nodes_row = self._query_dicts("SELECT COUNT(*) AS cnt FROM wireless_nodes")[0]
        rogue_row = self._query_dicts(
            "SELECT COUNT(*) AS cnt FROM wireless_nodes WHERE node_category = 'Suspected/Rogue'"
        )[0]
        return {
            "total_packets": int(total_row["cnt"]),
            "normal_packets": int(normal_row["cnt"]),
            "suspicious_packets": int(suspicious_row["cnt"]),
            "total_alerts": int(alerts_row["cnt"]),
            "total_nodes": int(nodes_row["cnt"]),
            "rogue_nodes": int(rogue_row["cnt"]),
            "active_backend": self.active_backend,
            "backend_detail": self.backend_detail,
        }

    def get_traffic_records(self, limit: int = 200) -> list[dict[str, Any]]:
        ph = self._ph()
        return self._query_dicts(
            f"SELECT * FROM traffic_records ORDER BY id DESC LIMIT {ph}", (int(limit),)
        )

    def get_alerts(self, limit: int = 200) -> list[dict[str, Any]]:
        ph = self._ph()
        return self._query_dicts(
            f"SELECT * FROM detection_alerts ORDER BY id DESC LIMIT {ph}", (int(limit),)
        )

    def get_nodes(self) -> list[dict[str, Any]]:
        return self._query_dicts(
            "SELECT * FROM wireless_nodes ORDER BY node_category ASC, packet_count DESC"
        )

    def get_channel_stats(self) -> list[dict[str, Any]]:
        return self._query_dicts(
            """
            SELECT channel,
                   COUNT(*) AS total_packets,
                   SUM(CASE WHEN final_classification = 'Normal' THEN 1 ELSE 0 END) AS normal_packets,
                   SUM(CASE WHEN final_classification = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_packets
            FROM traffic_records
            GROUP BY channel
            ORDER BY channel ASC
            """
        )

    def get_category_breakdown(self) -> list[dict[str, Any]]:
        return self._query_dicts(
            """
            SELECT activity_category, COUNT(*) AS count
            FROM detection_alerts
            GROUP BY activity_category
            ORDER BY count DESC
            """
        )

    def get_latest_evaluation(self) -> dict[str, Any] | None:
        rows = self._query_dicts("SELECT * FROM model_evaluations ORDER BY id DESC LIMIT 1")
        if not rows:
            return None
        row = rows[0]
        row["confusion_matrix"] = json.loads(row.get("confusion_matrix_json") or "[]")
        row["feature_importances"] = json.loads(row.get("feature_importances_json") or "[]")
        row["is_synthetic"] = bool(row.get("is_synthetic", 1))
        return row
