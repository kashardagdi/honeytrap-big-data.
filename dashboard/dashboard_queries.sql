-- =========================================================================
-- HONEYTRAP SUPERSET DASHBOARD - ANALYTICAL QUERIES
-- Use these 3 core queries to create charts in Apache Superset (Port 8088)
-- =========================================================================

-- CHART 1: Real-Time Attack Timeline (Time-Series Line / Bar Chart)
-- Shows incoming attack velocity over time across all honeypot decoys.
SELECT
    metric_time,
    source_type,
    layer_source,
    event_count,
    high_risk_count,
    auth_failures
FROM v_attack_timeline
ORDER BY metric_time DESC
LIMIT 100;


-- CHART 2: Decoy Threat Exposure Breakdown (Donut / Pie Chart)
-- Visualizes which decoy systems (SSH vs Web vs API) are taking the most heat.
SELECT
    decoy_type,
    total_events,
    threat_events,
    auth_failures,
    avg_threat_score
FROM v_decoy_distribution;


-- CHART 3: Top Threat Actors & Attack Entities (Table / Ranked Bar Chart)
-- Shows the most active and dangerous attackers based on risk and breach attempts.
SELECT
    entity_key AS attacker_id,
    decoys_targeted,
    total_interactions,
    total_auth_failures,
    total_high_risk_events,
    overall_avg_risk,
    last_seen
FROM v_top_attackers
LIMIT 15;


-- BONUS CHART 4: Real-time Live Security Alerts Feed (Table View)
-- Displays immediate automated alert triggers from the speed layer.
SELECT
    alert_time,
    entity_key,
    threat_category,
    severity,
    description,
    source_type,
    trigger_count
FROM speed_security_alerts
ORDER BY alert_time DESC
LIMIT 20;
