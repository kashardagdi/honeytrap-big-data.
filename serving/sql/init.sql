-- =========================================================================
-- HONEYTRAP DATA PLATFORM - SERVING LAYER SCHEMA
-- Lambda Architecture: Batch Views + Speed Views + Unified Merged View
-- =========================================================================

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- -------------------------------------------------------------------------
-- 1. BATCH SYNC METADATA (Coordinates the Lambda Boundary)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS batch_sync_metadata (
    id SERIAL PRIMARY KEY,
    batch_job_id VARCHAR(64) NOT NULL,
    last_batch_cutoff_time TIMESTAMPTZ NOT NULL,
    records_processed BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'SUCCESS',
    execution_duration_sec NUMERIC(10, 2) DEFAULT 0.0,
    completed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Seed initial cutoff if empty (defaults to epoch)
INSERT INTO batch_sync_metadata (batch_job_id, last_batch_cutoff_time, records_processed, status)
SELECT 'init_seed', '2000-01-01 00:00:00+00'::timestamptz, 0, 'SUCCESS'
WHERE NOT EXISTS (SELECT 1 FROM batch_sync_metadata);

-- -------------------------------------------------------------------------
-- 2. SPEED LAYER TABLES (Live 1-Minute Windowed Aggregates & Alerts)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS speed_threat_metrics (
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    entity_key VARCHAR(128) NOT NULL,
    source_type VARCHAR(32) NOT NULL,
    total_events INT NOT NULL DEFAULT 0,
    failed_auth_count INT NOT NULL DEFAULT 0,
    high_risk_event_count INT NOT NULL DEFAULT 0,
    avg_risk_weight NUMERIC(5, 2) NOT NULL DEFAULT 0.0,
    distinct_resources_accessed INT NOT NULL DEFAULT 0,
    detected_attack_types VARCHAR(255) DEFAULT 'normal',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (window_start, entity_key, source_type)
);

CREATE INDEX IF NOT EXISTS idx_speed_window ON speed_threat_metrics (window_start, window_end);
CREATE INDEX IF NOT EXISTS idx_speed_entity ON speed_threat_metrics (entity_key);

-- Real-time Security Alerts Table (Live Alert Feed)
CREATE TABLE IF NOT EXISTS speed_security_alerts (
    alert_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    alert_time TIMESTAMPTZ NOT NULL,
    entity_key VARCHAR(128) NOT NULL,
    threat_category VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    description TEXT NOT NULL,
    source_type VARCHAR(32) NOT NULL,
    trigger_count INT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_alerts_time ON speed_security_alerts (alert_time DESC);

-- -------------------------------------------------------------------------
-- 3. BATCH LAYER TABLES (Authoritative Recomputed Historical Master Views)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS batch_threat_metrics (
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    entity_key VARCHAR(128) NOT NULL,
    source_type VARCHAR(32) NOT NULL,
    total_events INT NOT NULL DEFAULT 0,
    failed_auth_count INT NOT NULL DEFAULT 0,
    high_risk_event_count INT NOT NULL DEFAULT 0,
    avg_risk_weight NUMERIC(5, 2) NOT NULL DEFAULT 0.0,
    distinct_resources_accessed INT NOT NULL DEFAULT 0,
    detected_attack_types VARCHAR(255) DEFAULT 'normal',
    batch_job_id VARCHAR(64) NOT NULL,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (window_start, entity_key, source_type)
);

CREATE INDEX IF NOT EXISTS idx_batch_window ON batch_threat_metrics (window_start, window_end);
CREATE INDEX IF NOT EXISTS idx_batch_entity ON batch_threat_metrics (entity_key);

-- -------------------------------------------------------------------------
-- 4. UNIFIED MERGED VIEW (Preventing Double Counting at the Boundary)
-- -------------------------------------------------------------------------
-- Rule:
-- - Batch is authoritative for all data strictly before last_batch_cutoff_time.
-- - Speed fills all real-time data at or after last_batch_cutoff_time.
CREATE OR REPLACE VIEW v_merged_threat_analytics AS
WITH current_watermark AS (
    SELECT COALESCE(MAX(last_batch_cutoff_time), '2000-01-01 00:00:00+00'::timestamptz) AS cutoff
    FROM batch_sync_metadata
    WHERE status = 'SUCCESS'
)
-- Authoritative Historical Partition (Batch)
SELECT
    b.window_start,
    b.window_end,
    b.entity_key,
    b.source_type,
    b.total_events,
    b.failed_auth_count,
    b.high_risk_event_count,
    b.avg_risk_weight,
    b.distinct_resources_accessed,
    b.detected_attack_types,
    'BATCH' AS layer_source
FROM batch_threat_metrics b, current_watermark w
WHERE b.window_start < w.cutoff

UNION ALL

-- Live Real-Time Partition (Speed)
SELECT
    s.window_start,
    s.window_end,
    s.entity_key,
    s.source_type,
    s.total_events,
    s.failed_auth_count,
    s.high_risk_event_count,
    s.avg_risk_weight,
    s.distinct_resources_accessed,
    s.detected_attack_types,
    'SPEED' AS layer_source
FROM speed_threat_metrics s, current_watermark w
WHERE s.window_start >= w.cutoff;

-- -------------------------------------------------------------------------
-- 5. ANALYTICAL VIEWS FOR BI & SUPERSET DASHBOARD
-- -------------------------------------------------------------------------

-- View 1: Top Attackers Summary
CREATE OR REPLACE VIEW v_top_attackers AS
SELECT
    entity_key,
    COUNT(DISTINCT source_type) AS decoys_targeted,
    SUM(total_events) AS total_interactions,
    SUM(failed_auth_count) AS total_auth_failures,
    SUM(high_risk_event_count) AS total_high_risk_events,
    ROUND(AVG(avg_risk_weight), 2) AS overall_avg_risk,
    MAX(window_end) AS last_seen
FROM v_merged_threat_analytics
GROUP BY entity_key
ORDER BY total_high_risk_events DESC, total_auth_failures DESC;

-- View 2: Attack Type Timeline (Tumbling Window)
CREATE OR REPLACE VIEW v_attack_timeline AS
SELECT
    date_trunc('minute', window_start) AS metric_time,
    source_type,
    layer_source,
    SUM(total_events) AS event_count,
    SUM(high_risk_event_count) AS high_risk_count,
    SUM(failed_auth_count) AS auth_failures
FROM v_merged_threat_analytics
GROUP BY date_trunc('minute', window_start), source_type, layer_source
ORDER BY metric_time DESC;

-- View 3: Decoy Target Distribution
CREATE OR REPLACE VIEW v_decoy_distribution AS
SELECT
    source_type AS decoy_type,
    SUM(total_events) AS total_events,
    SUM(failed_auth_count) AS auth_failures,
    SUM(high_risk_event_count) AS threat_events,
    ROUND(AVG(avg_risk_weight), 2) AS avg_threat_score
FROM v_merged_threat_analytics
GROUP BY source_type;

-- View 4: Synthetic Generator vs. Live Decoy Traps Breakdown
CREATE OR REPLACE VIEW v_synthetic_vs_decoy AS
SELECT
    CASE
        WHEN entity_key ~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' OR entity_key = 'unknown'
            THEN 'Live Decoy Trap'
        ELSE 'Synthetic Generator'
    END AS traffic_origin,
    source_type,
    layer_source,
    SUM(total_events) AS total_events,
    SUM(high_risk_event_count) AS high_risk_events,
    SUM(failed_auth_count) AS auth_failures,
    ROUND(AVG(avg_risk_weight), 2) AS avg_risk_score
FROM v_merged_threat_analytics
GROUP BY 1, 2, 3;
