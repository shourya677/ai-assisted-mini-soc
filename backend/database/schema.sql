
PRAGMA foreign_keys = ON;

-- ==========================================
-- SECURITY EVENTS
-- ==========================================

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT DEFAULT '',
    source_ip TEXT DEFAULT '',
    destination_ip TEXT DEFAULT '',
    destination_port INTEGER,
    protocol TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
ON security_events(timestamp);

CREATE INDEX IF NOT EXISTS idx_events_source_ip
ON security_events(source_ip);


-- ==========================================
-- RULE-BASED ALERTS
-- ==========================================

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    source_ip TEXT DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 1,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity
ON alerts(severity);

CREATE INDEX IF NOT EXISTS idx_alerts_source_ip
ON alerts(source_ip);


-- ==========================================
-- INCIDENTS
-- ==========================================

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    source_ip TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    summary TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_incidents_status
ON incidents(status);

CREATE INDEX IF NOT EXISTS idx_incidents_source_ip
ON incidents(source_ip);


-- ==========================================
-- INCIDENT-ALERT RELATIONSHIP
-- ==========================================

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL,
    alert_id INTEGER NOT NULL,
    PRIMARY KEY (incident_id, alert_id),

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    FOREIGN KEY (alert_id)
        REFERENCES alerts(id)
        ON DELETE CASCADE
);


-- ==========================================
-- RULE-BASED ALERT STATUSES
-- ==========================================

CREATE TABLE IF NOT EXISTS alert_statuses (
    alert_id INTEGER PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'OPEN',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (alert_id)
        REFERENCES alerts(id)
        ON DELETE CASCADE,

    CHECK (
        status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')
    )
);


-- ==========================================
-- MACHINE LEARNING ANOMALY ALERTS
-- ==========================================

CREATE TABLE IF NOT EXISTS ml_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_user TEXT NOT NULL,
    source_computer TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    anomaly_score REAL NOT NULL,
    severity TEXT NOT NULL DEFAULT 'UNASSESSED',
    message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ml_alerts_source_user
ON ml_alerts(source_user);

CREATE INDEX IF NOT EXISTS idx_ml_alerts_source_computer
ON ml_alerts(source_computer);

CREATE INDEX IF NOT EXISTS idx_ml_alerts_window_start
ON ml_alerts(window_start);
-- ==========================================
-- ML PROCESSING RUNS
-- ==========================================

CREATE TABLE IF NOT EXISTS ml_processing_runs (
    id TEXT PRIMARY KEY,
    file_hash TEXT NOT NULL,
    filename TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PROCESSING',
    records_processed INTEGER NOT NULL DEFAULT 0,
    valid_records INTEGER NOT NULL DEFAULT 0,
    total_windows INTEGER NOT NULL DEFAULT 0,
    anomaly_count INTEGER NOT NULL DEFAULT 0,
    alerts_saved INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_ml_processing_runs_file_hash
ON ml_processing_runs(file_hash);

CREATE INDEX IF NOT EXISTS idx_ml_processing_runs_status
ON ml_processing_runs(status);