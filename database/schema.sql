-- MySQL 8.0 Schema for WIDS Multi-Channel MITM Detection Framework
-- Note: database.py also creates compatible tables automatically for SQLite fallback.

CREATE DATABASE IF NOT EXISTS wids_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE wids_db;

CREATE TABLE IF NOT EXISTS traffic_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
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
    is_protected TINYINT(1) NOT NULL DEFAULT 1,
    final_classification VARCHAR(32) NOT NULL,
    detection_method VARCHAR(32) NOT NULL,
    ml_probability DOUBLE NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS detection_alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    alert_timestamp VARCHAR(64) NOT NULL,
    source_mac VARCHAR(32) NOT NULL,
    bssid VARCHAR(32) NOT NULL,
    channel INT NOT NULL,
    detection_method VARCHAR(32) NOT NULL,
    signature_triggered VARCHAR(128) NULL,
    activity_category VARCHAR(64) NOT NULL,
    classification VARCHAR(32) NOT NULL,
    confidence DOUBLE NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'Suspected Indicator',
    description TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS wireless_nodes (
    mac_address VARCHAR(32) PRIMARY KEY,
    node_category VARCHAR(32) NOT NULL,
    associated_bssid VARCHAR(32) DEFAULT '',
    ssid VARCHAR(128) DEFAULT '',
    channels_seen VARCHAR(128) NOT NULL,
    packet_count INT NOT NULL DEFAULT 0,
    avg_signal_dbm DOUBLE NULL,
    reason TEXT NOT NULL,
    first_seen VARCHAR(64) NOT NULL,
    last_seen VARCHAR(64) NOT NULL,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS model_evaluations (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    model_name VARCHAR(64) NOT NULL,
    dataset_source VARCHAR(128) NOT NULL,
    is_synthetic TINYINT(1) NOT NULL DEFAULT 1,
    accuracy DOUBLE NOT NULL,
    precision_score DOUBLE NOT NULL,
    recall_score DOUBLE NOT NULL,
    f1_score DOUBLE NOT NULL,
    confusion_matrix_json TEXT NOT NULL,
    feature_importances_json TEXT NULL,
    train_samples INT NOT NULL,
    test_samples INT NOT NULL,
    evaluated_at VARCHAR(64) NOT NULL,
    notes TEXT NULL
);
