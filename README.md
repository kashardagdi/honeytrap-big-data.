# HoneyTrap — Distributed Real-Time Cybersecurity Threat Intelligence Platform

**Architecture:** Lambda Architecture (Dual-Path)  
**Domain:** Cybersecurity | Big Data Analytics | Threat Intelligence  
**Technology Stack:** Python 3.11, Apache Kafka (KRaft 7.6.1), PostgreSQL 15.7, Docker, FastAPI, Apache Superset 4.0.2  
**Dashboard:** Apache Superset 4.0.2 (`http://localhost:8088/superset/dashboard/2/`)

---

## 1. Project Overview

HoneyTrap is a distributed, real-time cybersecurity threat intelligence platform designed to capture, process, analyze, and visualize suspicious activities through multiple honeypot decoys.

The platform simulates an enterprise cybersecurity monitoring environment in which intentionally exposed services attract suspicious interactions. These interactions are captured as security events and processed through a distributed data pipeline running 100% locally via Docker Compose (with optional AWS S3 support).

The system follows **Lambda Architecture (Option A)**, combining real-time stream processing with historical batch processing to provide both immediate threat visibility and reliable, deduplicated long-term analytics.

HoneyTrap uses three different honeypot decoys plus a live stream generator:

- **Web Decoy (`:8080`)** — Monitors suspicious web access and reconnaissance attempts (`/login`, `/admin`, `/backup`, `/database`) and hosts an interactive **Live Attack Simulator UI** at `/simulator`.
- **API Decoy (`:8000`)** — Captures unauthorized and suspicious REST API probes (`/api/config`, `/api/users`, `/api/secret/keys`, endpoint scans).
- **SSH Decoy (`:2222`)** — Simulates an OpenSSH server (`OpenSSH_8.9p1`) over TCP sockets to capture brute-force login attempts.
- **Synthetic Event Generator** — Emits configurable continuous streams (50+ events/sec default) across 5 scenarios with on-demand duplicate and late-event fault injection.

Captured events are split-written simultaneously to **Apache Kafka** (Speed path) and **partitioned JSONL files** under `data/batch/dt=YYYY-MM-DD/hr=HH/` (permanent Batch Master Archive). The Speed Layer processes live events for immediate threat detection, while the Batch Layer performs idempotent historical deduplication and reconciliation.

**PostgreSQL 15.7** acts as the central serving database, and **Apache Superset 4.0.2** provides a live auto-refreshing dashboard for cybersecurity monitoring and threat intelligence.

---

## 2. Problem Statement

Modern cybersecurity environments generate large volumes of security events from different services, endpoints, and network interactions.

Analyzing these events presents several challenges:

- Detecting suspicious activity within seconds.
- Identifying repeated login attempts (`AUTH_BURST`) and endpoint scanning (`RESOURCE_ENUMERATION`).
- Managing high-velocity streams of incoming security events (50+ events/second).
- Preventing duplicate events from inflating historical counts.
- Handling delayed or out-of-order events via event-time windowing and watermarks.
- Maintaining a permanent, append-only historical archive of captured events.
- Combining real-time monitoring with historical analysis without double-counting at the boundary.
- Presenting unified security intelligence in an understandable visual dashboard.

Traditional batch-only analytics systems cannot provide sub-minute visibility into ongoing attacks, while stream-only systems with short retention lack permanent historical recomputation. HoneyTrap solves this through a dual-path Lambda Architecture.

---

## 3. Project Objectives

The primary objectives of HoneyTrap are:

1. Develop multiple honeypot decoys (Web, API, SSH) to simulate vulnerable enterprise services.
2. Capture suspicious interactions from different attack surfaces plus an interactive `/simulator` UI.
3. Enforce a structured Common Data Contract for all downstream processing.
4. Implement distributed event ingestion using Apache Kafka (KRaft mode, 3 partitions).
5. Maintain a permanent, date/hour-partitioned historical archive (`data/batch/dt=YYYY-MM-DD/hr=HH/`).
6. Implement real-time threat detection through 60-second event-time tumbling windows.
7. Perform idempotent historical deduplication and aggregation through scheduled Batch processing.
8. Handle injected duplicate (5%) and late-arriving (5%) events reliably.
9. Combine real-time and historical analytics in PostgreSQL (`v_merged_threat_analytics`) with zero double-counting.
10. Visualize unified synthetic + live decoy metrics through an auto-refreshing Apache Superset dashboard.

---

## 4. System Architecture

HoneyTrap follows **Lambda Architecture**, consisting of four coordinated architectural layers:

```mermaid
flowchart TD
    subgraph Sources["1. Event Sources & Live Decoys"]
        D_SSH["SSH Decoy (:2222)"]
        D_WEB["Web Decoy (:8080) & /simulator UI"]
        D_API["API Decoy (:8000)"]
        GEN["Synthetic Stream Producer<br/>(50 eps | 5% Dups | 5% Late)"]
    end

    subgraph SplitWrite["Split-Write Dual-Path Ingestion"]
        P_KAFKA["Speed Target: Kafka Topic<br/>(honeypot_events, 3 Partitions)"]
        P_BATCH["Batch Target: Partitioned Master Archive<br/>(data/batch/dt=YYYY-MM-DD/hr=HH/)"]
    end

    subgraph MessageBroker["Message Broker Tier"]
        KAFKA["Apache Kafka 7.6.1 (KRaft Mode)<br/>Port: 9092 | Retention: 7 Days (168h)"]
    end

    subgraph SpeedLayer["2. Speed Layer (streaming_processor.py)"]
        STREAM["Continuous Stream Processor<br/>• 60s Event-Time Tumbling Windows<br/>• 180s Allowed-Lateness Watermark<br/>• 10s PostgreSQL Flush & Live Alerts"]
    end

    subgraph BatchLayer["3. Batch Layer (batch_processor.py)"]
        BATCH["Scheduled Idempotent Batch Engine<br/>• Event ID Deduplication<br/>• Atomic Window Replace<br/>• Cutoff Watermark Advance"]
    end

    subgraph ServingLayer["4. Serving Tier (PostgreSQL 15.7 :5432)"]
        V_SPEED[("speed_threat_metrics &<br/>speed_security_alerts")]
        V_BATCH[("batch_threat_metrics")]
        META[("batch_sync_metadata<br/>(last_batch_cutoff_time)")]
        V_MERGED{{"v_merged_threat_analytics<br/>(Zero Double-Counting Boundary)"}}
    end

    subgraph Visualization["5. Visualization Tier"]
        SUPERSET["Apache Superset 4.0.2 (:8088)<br/>6 Live Charts | 10s Auto-Refresh"]
    end

    D_SSH --> P_KAFKA
    D_WEB --> P_KAFKA
    D_API --> P_KAFKA
    GEN --> P_KAFKA
    GEN --> P_BATCH

    P_KAFKA --> KAFKA
    KAFKA --> STREAM
    STREAM -->|ON CONFLICT Upsert| V_SPEED

    P_BATCH --> BATCH
    BATCH -->|Atomic Delete + Insert| V_BATCH
    BATCH -->|Advance Cutoff| META

    V_SPEED -.-> V_MERGED
    V_BATCH -.-> V_MERGED
    META -.-> V_MERGED

    V_MERGED --> SUPERSET
```

### 4.1 Data Ingestion Layer (`producer/`)

The ingestion layer receives structured events generated by `kafka_producer.py` (using `LiveStreamGenerator`) and the three live honeypot decoys.

Apache Kafka (KRaft mode, no ZooKeeper) acts as the distributed message broker using topic **`honeypot_events`** (`3` partitions, `7`-day / `168`-hour retention = `604800000` ms).

For every generated event, `SplitWriter` performs a **split-write** into two paths:

- **Real-time path (Speed):** Published to Kafka (`acks="all"`, `retries=5`, `gzip` compression) for immediate stream consumption.
- **Batch path (Master Archive):** Buffered in memory (`250` events or `15.0` seconds to avoid tiny files) and written to permanent, append-only JSONL partitions under `data/batch/dt=YYYY-MM-DD/hr=HH/` (with optional Amazon S3 upload when `WRITE_TO_S3=true` and `S3_BUCKET` are set).

### 4.2 Speed Layer (`streaming/`)

The Speed Layer (`streaming_processor.py` & `streaming_analytics.py`) provides low-latency processing and immediate threat detection.

- Consumes continuously from Kafka topic `honeypot_events` (`poll(timeout_ms=500, max_records=200)`).
- Groups events into **60-second event-time tumbling windows** (`WINDOW_SECONDS=60`).
- Enforces an **allowed-lateness watermark of 180 seconds** (`ALLOWED_LATENESS_SECONDS=180`), dropping events older than `max_event_time - 180s` while allowing moderately delayed events into their true window.
- Evaluates `ThreatDetector` rules in every window:
  - **`AUTH_BURST` (`HIGH`):** `>= 5` failed login attempts within a window.
  - **`RESOURCE_ENUMERATION` (`MEDIUM`):** `>= 10` distinct resources/endpoints scanned within a window.
  - **`CRITICAL_ANOMALY` (`CRITICAL`):** Any hostile event with `risk_weight >= 9`.
- Flushes aggregated metrics and alerts every **10 seconds** (`FLUSH_INTERVAL=10.0`) into PostgreSQL tables:
  - `speed_threat_metrics` (via idempotent `ON CONFLICT (window_start, entity_key, source_type) DO UPDATE`)
  - `speed_security_alerts`

### 4.3 Batch Layer (`batch/`)

The Batch Layer (`batch_processor.py` & `batch_analytics.py`) provides authoritative historical processing and reconciliation.

- Runs continuously on a configurable schedule (`BATCH_INTERVAL_SECONDS=300` in Docker, configurable to `3600` hourly) or on demand via `python batch_processor.py`.
- Defaults to the **most recently completed UTC hour** (or a specified `--partition dt=YYYY-MM-DD/hr=HH`) so live Speed windows are never shadowed by future cutoffs.
- Reads archived JSONL files from `data/batch/dt=.../hr=.../` (or S3, with fallback to `data/raw/honeypot_events.jsonl`).
- Deduplicates records by `event_id` via `deduplicate_events()`, retaining the record with the newest `ingest_time`.
- Applies identical threat-classification thresholds (`failed_auth >= 5`, `distinct_resources >= 10`, `risk_weight >= 9`).
- Atomically deletes existing rows for `(window_start, window_end)` and inserts fresh aggregates into **`batch_threat_metrics`** (guaranteeing 100% idempotency).
- Advances `last_batch_cutoff_time` (capped at `min(window_end, current_minute)`) in **`batch_sync_metadata`**.

### 4.4 Serving Layer (`serving/sql/init.sql`)

PostgreSQL 15.7 (`analytics_db`) acts as the central serving store uniting Batch and Speed outputs.

The core unified view is **`v_merged_threat_analytics`**:

```sql
WITH current_watermark AS (
    SELECT COALESCE(MAX(last_batch_cutoff_time), '2000-01-01 00:00:00+00'::timestamptz) AS cutoff
    FROM batch_sync_metadata
    WHERE status = 'SUCCESS'
)
SELECT b.*, 'BATCH' AS layer_source
FROM batch_threat_metrics b, current_watermark w
WHERE b.window_start < w.cutoff
UNION ALL
SELECT s.*, 'SPEED' AS layer_source
FROM speed_threat_metrics s, current_watermark w
WHERE s.window_start >= w.cutoff;
```

Additional analytical SQL views built on top of `v_merged_threat_analytics`:

- **`v_top_attackers`** — Ranks entities by `total_high_risk_events`, `total_auth_failures`, and `decoys_targeted`.
- **`v_attack_timeline`** — Minute-by-minute attack volume split by `source_type` and `layer_source`.
- **`v_decoy_distribution`** — Event counts, failures, threats, and average risk per decoy (`ssh`, `api`, `web`).
- **`v_synthetic_vs_decoy`** — Compares `Live Decoy Trap` traffic (IP-based entities) against `Synthetic Generator` traffic.

---

## 5. Honeypot Decoy Components (`decoys/`)

HoneyTrap runs three always-on decoy containers to trap interactive attacks alongside the synthetic generator:

### 5.1 Web Decoy & Attack Simulator UI (`decoys/web/web_decoy.py`)

Simulates a corporate web portal and captures probes to sensitive-looking endpoints:
- **Monitored Trap Endpoints:** `/login` (`GET`/`POST`), `/admin`, `/admin/users`, `/admin/settings`, `/robots.txt`, `/backup`, `/database`.
- **Interactive Simulator UI (`http://localhost:8080/simulator`):** Built-in dark-themed web console enabling 1-click Web, API, and SSH attacks, custom payload injection, and live PostgreSQL alert monitoring.
- **Service Port:** `8080`

### 5.2 API Decoy (`decoys/api/api_decoy.py`)

Simulates an enterprise REST API server via catch-all routing (`GET`, `POST`, `PUT`, `DELETE` on `/{path:path}`):
- Assigns Risk `9` (`unauthorized_request`) for sensitive keywords (`admin`, `config`, `settings`, `env`, `key`, `secret`).
- Assigns Risk `6` (`resource_access`) for `user`, `order`, `product` endpoints and Risk `5` (`endpoint_scan`) for general probes.
- **Service Port:** `8000`

### 5.3 SSH Decoy (`decoys/ssh/ssh_decoy.py`)

Simulates an SSH server over raw TCP sockets:
- Presents an `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` banner.
- Logs `session_open` (Risk `5`) and failed `login_attempt` payloads (Risk `8`), publishing events directly to Kafka.
- **Service Port:** `2222`

---

## 6. Event Generation and Event Structure

`producer/synthetic_event_generator.py` provides both an offline 10,000-event baseline generator (`data/raw/honeypot_events.jsonl`) and the continuous `LiveStreamGenerator`.

Supported scenarios:
- **Normal Activity** (`normal_activity` / `normal_live`)
- **Authentication Burst** (`auth_burst` / `auth_burst_live`)
- **Resource Enumeration** (`resource_enumeration` / `enumeration_live`)
- **Cross-Decoy Traversal** (`cross_decoy` / `cross_decoy_live`)
- **Random Suspicious Activity** (`random_suspicious`)

On-demand fault-injection CLI switches (`kafka_producer.py`):
- `--rate 50` (configurable events/sec)
- `--duplicate-rate 0.05` (5% re-emitted duplicate `event_id`s)
- `--late-rate 0.05` & `--late-seconds 300` (5% out-of-order timestamps)

### Common Data Contract (`schema_version: "1.0"`)

| Attribute | Data Type | Description |
|---|---|---|
| `event_id` | String (UUID v4) | Unique identifier used for batch deduplication |
| `event_time` | String (ISO-8601 UTC) | Timestamp when the event occurred (drives windows & watermarks) |
| `ingest_time` | String (ISO-8601 UTC) | Timestamp when the event entered the pipeline |
| `entity_key` | String | Source entity / attacker IP (Kafka partition key) |
| `source_type` | String | Originating category (`ssh`, `web`, `api`) |
| `decoy_id` | String | Sensor ID (`ssh_01`, `web_01`, `api_01`) |
| `session_id` | String | Interaction session identifier |
| `event_type` | String | Event classification (`authentication`, `web_access`, `api_access`, etc.) |
| `action` | String | Action performed (`login_attempt`, `admin_page_access`, etc.) |
| `outcome` | String | Interaction outcome (`success`, `failure`) |
| `resource_id` | String | Target URL or resource path |
| `risk_weight` | Integer (1–10) | Assigned severity score |
| `bytes_transferred` | Integer | Payload transfer size in bytes |
| `response_time_ms` | Float | Response duration in milliseconds |
| `schema_version` | String | Contract version (`"1.0"`) |
| `test_run_id` | String | Scenario or `"live_decoy"` tag |

---

## 7. End-to-End Data Flow

1. **Stage 1 — Activity Generation:** Synthetic traffic (50 eps) and manual decoy probes generate activity.
2. **Stage 2 — Decoy Interaction:** Web (`:8080`), API (`:8000`), and SSH (`:2222`) traps capture real requests.
3. **Stage 3 — Event Capture:** Events are formatted using the Common Data Contract (`schema_version: "1.0"`).
4. **Stage 4 — Dual-Path Split-Write:** The producer publishes events to Kafka (`honeypot_events`) and flushes buffered JSONL chunks to `data/batch/dt=YYYY-MM-DD/hr=HH/`.
5. **Stage 5 — Speed Processing:** `streaming_processor.py` reads Kafka, applies 60s tumbling windows + 180s watermark, detects threats, and upserts to PostgreSQL every 10s.
6. **Stage 6 — Batch Processing:** `batch_processor.py` reads partitioned JSONL archives, deduplicates by `event_id`, atomically replaces `batch_threat_metrics`, and updates `batch_sync_metadata`.
7. **Stage 7 — Serving Merge:** `v_merged_threat_analytics` cleanly joins `BATCH` (`< cutoff`) and `SPEED` (`>= cutoff`) with zero double-counting.
8. **Stage 8 — Visualization:** Apache Superset auto-refreshes every 10 seconds to render unified analytics.

---

## 8. Fault Tolerance and Data Reliability

- **Kafka vs. Archive Resilience:** Kafka producer uses `acks="all"` and `retries=5`. Because events are split-written, temporary Kafka delays do not prevent the permanent master archive (`data/batch/`) from preserving history, and `streaming_processor.py` automatically reconnects with retry loops if PostgreSQL or Kafka restarts.
- **Duplicate Event Handling:** Producer tests inject 5% duplicates (`event_id` collisions). The Batch Layer runs `deduplicate_events()` before aggregation, ensuring historical tables remain duplicate-free.
- **Late-Arriving Events:** The Speed Layer accepts events up to 180 seconds late via event-time watermarking and drops older events so memory stays bounded; dropped late events are still saved in `data/batch/` and recovered by the Batch Layer.
- **Idempotent Database Updates:** Batch writes execute `DELETE` + `INSERT ... ON CONFLICT DO UPDATE` inside an atomic transaction, and `v_merged_threat_analytics` guarantees zero double-counting across the batch/speed boundary.

---

## 9. Technology Stack

| Technology | Version / Role | Purpose |
|---|---|---|
| Python | `3.11` | Event generation, stream processing, batch analytics, and decoys |
| FastAPI & Uvicorn | `0.165.0` / `0.54.0` | Web & API decoy services + `/simulator` UI |
| Apache Kafka | `confluentinc/cp-kafka:7.6.1` (KRaft) | Distributed 3-partition event streaming broker |
| JSONL | Append-only partitioned files | Historical master archive (`dt=YYYY-MM-DD/hr=HH/`) |
| PostgreSQL | `postgres:15.7` | Serving layer store, metadata watermark, and analytical SQL views |
| Apache Superset | `apache/superset:4.0.2` | Live auto-refreshing SOC dashboard and SQL Lab |
| Docker & Compose | `v5.5.0` | Containerized 10-service local orchestration |
| PowerShell | Windows CLI | Local launcher (`run_local.ps1`) & live attack demo (`attack_demo.ps1`) |

---

## 10. Docker-Based Deployment & Quickstart

All 10 services run locally via `docker-compose.yml` with pinned image versions and healthcheck ordering:

`kafka` $\rightarrow$ `kafka-init` $\rightarrow$ `postgres` $\rightarrow$ `producer`, `streaming`, `batch-scheduler`, `superset`, `web-decoy`, `api-decoy`, `ssh-decoy`.

### Quickstart Commands

```powershell
# 1. Start the entire platform locally (no AWS credentials required)
docker-compose up -d --build

# 2. Verify all 9 running containers
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# 3. Open the Live Attack Simulator UI
#    http://localhost:8080/simulator

# 4. Open the Apache Superset Dashboard (admin / Admin123!Safe)
#    http://localhost:8088/superset/dashboard/2/

# 5. Trigger a manual idempotent Batch reconciliation run
docker exec honeytrap-platform-batch-scheduler-1 python batch_processor.py
```

---

## 11. Apache Superset Dashboard

Apache Superset serves the unified visualization layer at **`http://localhost:8088/superset/dashboard/2/`** (auto-provisioned via `dashboard/setup_superset_dashboard.py` and exported in `dashboard/honeytrap_dashboard.zip` with **10-second auto-refresh**).

**Dashboard Title:** `HoneyTrap Security Operations Center (Lambda Architecture)`

### Implemented Live Charts

1. **Total Unified Events (Batch + Speed)** (`big_number_total` on `v_merged_threat_analytics`) — Live KPI combining synthetic and decoy telemetry.
2. **Synthetic Generator vs. Live Decoy Traps** (`pie` donut on `v_synthetic_vs_decoy`) — Shows live decoy trap traffic alongside synthetic 50 eps streams.
3. **Attacks by Decoy Type (SSH vs API vs Web)** (`pie` donut on `v_decoy_distribution`) — Breakdown across SSH, API, and Web traps.
4. **Attack Velocity Over Time (BATCH vs SPEED)** (`echarts_area` on `v_attack_timeline`) — 1-minute event timeline split by `layer_source` (`BATCH` vs `SPEED`).
5. **Top 10 High-Risk Threat Actors** (`echarts_timeseries_bar` on `v_top_attackers`) — Ranks worst entities by high-risk events and auth failures.
6. **Live Speed-Layer Security Alerts Feed** (`table` on `speed_security_alerts`) — Searchable real-time feed of `AUTH_BURST`, `RESOURCE_ENUMERATION`, and `CRITICAL_ANOMALY` alerts.

---

## 12. Testing and Validation

HoneyTrap provides built-in validation at every tier:

- **Offline Pipeline Self-Test (`test_pipeline_local.py`):** Verifies event generation, duplicate/late injection, local `dt=.../hr=...` partitioning, `ThreatDetector` rules, `deduplicate_events()`, and boundary cutoff math in 5 seconds without Docker.
- **Dataset Inspection & Scenario Validation:** `producer/inspect_dataset.py` and `producer/validate_scenarios.py` verify schema integrity and sliding-window thresholds on `data/raw/honeypot_events.jsonl`.
- **Live Attack Simulation:** `attack_demo.ps1` and the Web UI at `http://localhost:8080/simulator` fire real HTTP/TCP probes against Web (`:8080`), API (`:8000`), and SSH (`:2222`) decoys to verify end-to-end alerting in PostgreSQL and Superset.

---

## 13. Expected Outcomes

1. Capture of live attacks across Web, API, and SSH honeypot decoys.
2. Sustained 50+ events/sec synthetic stream with configurable duplicate and late-data injection.
3. Dual-path split-write into Apache Kafka and permanent date/hour partitioned JSONL storage.
4. Sub-minute real-time threat alerting via 60-second event-time tumbling windows and a 180-second watermark.
5. Idempotent hourly historical recomputation with `event_id` deduplication.
6. Boundary-safe unified querying in PostgreSQL (`v_merged_threat_analytics`) with zero double-counting.
7. Live 10-second auto-refreshing Apache Superset dashboard displaying both synthetic and decoy telemetry.

---

## 14. Key Features

- 3 live honeypot decoys (`web-decoy`, `api-decoy`, `ssh-decoy`) + interactive `/simulator` UI.
- Option A Lambda Architecture with dual-path Split-Write.
- 60-second event-time tumbling windows + 180-second allowed-lateness watermark.
- Idempotent Batch deduplication & atomic transaction updates.
- Strict boundary cutoff SQL view (`v_merged_threat_analytics`).
- Pre-built 6-chart Apache Superset dashboard + export bundle (`honeytrap_dashboard.zip`).
- 100% local Docker Compose execution with zero cloud costs.

---

## 15. Future Enhancements

- Machine learning-based anomaly scoring on historical feature vectors.
- Automated incident response notifications (Slack / Email / Webhook alerting).
- Geographic IP enrichment (GeoIP world map visualization in Superset).
- External threat-intelligence feed correlation.
- Cloud deployment on AWS EC2 + Amazon S3 + Managed RDS using existing `.env` toggles (`WRITE_TO_S3=true`).

---

## 16. Conclusion

HoneyTrap demonstrates how core Big Data Engineering principles—distributed messaging, dual-path Lambda Architecture, event-time windowing, watermarking, idempotent batch recomputation, and boundary-safe SQL serving—solve real-world cybersecurity monitoring challenges. By uniting live Apache Kafka ingestion, permanent partitioned archival, PostgreSQL serving views, and Apache Superset dashboards inside a single reproducible Docker stack, the platform delivers both sub-minute operational threat alerts and trustworthy historical analytics.

---

**Project:** HoneyTrap — Distributed Real-Time Cybersecurity Threat Intelligence Platform  
**Architecture:** Lambda Architecture  
**Primary Focus:** Big Data Engineering and Cybersecurity Threat Analytics  
**Visualization:** Apache Superset (`http://localhost:8088/superset/dashboard/2/`)
