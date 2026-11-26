# HoneyTrap: Real-Time Cybersecurity Threat Analytics Platform
### Lambda Architecture Big Data Project — 100% Local Laptop Execution (No AWS Required)

---

## 1. Executive Summary & Local Architecture

**HoneyTrap** is an end-to-end distributed data platform designed to capture, process, and analyze attack telemetry across honeypot decoys (SSH, Web applications, and REST APIs). Built strictly following the **Lambda Architecture (Dual-Path)** paradigm, HoneyTrap provides both low-latency operational threat detection (< 60 seconds) and high-accuracy, idempotent historical forensic analytics.

> **Zero AWS Required**: This project is configured to run **100% locally on your laptop**.
> - **Speed Layer Target**: Local Apache Kafka broker (KRaft mode).
> - **Batch Master Target**: Local append-only date/hour partitioned storage (`data/batch/dt=YYYY-MM-DD/hr=HH/`).
> - **Serving Store**: Local PostgreSQL 15.7 (`speed_threat_metrics`, `batch_threat_metrics`, and `v_merged_threat_analytics`).
> - **Visualization**: Local Apache Superset (`http://localhost:8088`).

### Architecture Diagram

```mermaid
flowchart TD
    subgraph Sources["1. Event Sources & Decoys (Local)"]
        D_SSH["SSH Decoy (:2222)"]
        D_WEB["Web Decoy (:8080)"]
        D_API["API Decoy (:8000)"]
        GEN["Synthetic Event Generator<br/>(Rate: 50+ eps, Fault Injection)"]
    end

    subgraph SplitWrite["Split-Write Dual-Path Ingestion"]
        P_KAFKA["Speed Target: Kafka Topic<br/>(honeypot_events)"]
        P_BATCH["Batch Target: Local Master Archive<br/>(data/batch/dt=YYYY-MM-DD/hr=HH/)"]
    end

    subgraph MessageBroker["Message Broker Tier"]
        KAFKA["Apache Kafka 7.6.1 (KRaft Mode)<br/>localhost:9092 | Retention: 7 Days"]
    end

    subgraph SpeedLayer["2. Speed Layer (Live Telemetry)"]
        STREAM["Streaming Processor<br/>• 1-Min Tumbling Windows<br/>• Watermark & Lateness Filter<br/>• Real-Time Threat Alerts"]
    end

    subgraph BatchLayer["3. Batch Layer (Authoritative Master)"]
        BATCH["Scheduled Batch Processor<br/>• Idempotent Hourly Recompute<br/>• Master Deduplication<br/>• Boundary Watermark Sync"]
    end

    subgraph ServingLayer["4. Serving Tier (PostgreSQL 15.7 :5432)"]
        V_SPEED[("speed_threat_metrics<br/>(1-min real-time views)")]
        V_BATCH[("batch_threat_metrics<br/>(Authoritative historical views)")]
        META[("batch_sync_metadata<br/>(last_batch_cutoff_time)")]
        V_MERGED{{"v_merged_threat_analytics<br/>(Boundary-deduplicated view)"}}
    end

    subgraph Visualization["5. Visualization Tier"]
        SUPERSET["Apache Superset 4.0.2 (:8088)<br/>• Real-Time Attack Velocity<br/>• Decoy Target Distribution<br/>• Top Threat Actors & Alerts"]
    end

    D_SSH --> GEN
    D_WEB --> GEN
    D_API --> GEN
    GEN --> P_KAFKA
    GEN --> P_BATCH

    P_KAFKA --> KAFKA
    KAFKA --> STREAM
    STREAM -->|Windowed Upserts| V_SPEED

    P_BATCH --> BATCH
    BATCH -->|Idempotent Replace| V_BATCH
    BATCH -->|Advance Cutoff| META

    V_SPEED -.-> V_MERGED
    V_BATCH -.-> V_MERGED
    META -.-> V_MERGED

    V_MERGED --> SUPERSET
```

---

## 2. Quick Local Verification (Run in 5 Seconds)

You can verify that 100% of the Lambda architecture logic works right now without starting any external servers:

```powershell
.\.venv\Scripts\python.exe test_pipeline_local.py
```
This self-contained test verifies:
1. **Event generation with fault injection** (injecting duplicates and late timestamps).
2. **Local partitioned batch storage** (`data/batch/dt=YYYY-MM-DD/hr=HH/`).
3. **Speed layer tumbling window threat detection** (detecting auth bursts and generating alerts).
4. **Batch layer deduplication and idempotent aggregation**.
5. **Serving layer boundary routing** (ensuring zero double-counting at the boundary).

---

## 3. Technology Decision Records (TDR)

### 3.1 Language & Runtime
* **Decision**: Python 3.11 with typed Pydantic models and psycopg2.
* **Justification**: Python offers first-class compatibility with Kafka (`kafka-python`), PostgreSQL, and lightweight decoy servers (`FastAPI`). It minimizes memory and CPU usage on a local laptop.

### 3.2 Message Broker / Replayable Log
* **Decision**: Apache Kafka 7.6.1 in **KRaft Mode** (no ZooKeeper dependency).
* **Justification**:
  * Eliminates the RAM overhead of ZooKeeper, running cleanly on a local laptop with capped heap (`-Xms256m -Xmx768m`).
  * Configured with 7-day retention (`retention.ms=604800000`) and 3 partitions for replay capability.

### 3.3 Speed Layer Engine
* **Decision**: Python Event-Time Tumbling Window Stream Consumer.
* **Justification**:
  * Computes 1-minute event-time tumbling aggregates with an allowed lateness watermark (180 seconds).
  * Performs stateful detection of high-risk scenarios (brute-force auth bursts, endpoint enumeration scans, and exploit attempts).
  * Direct low-latency upsert into PostgreSQL using `ON CONFLICT DO UPDATE`.

### 3.4 Batch Layer Engine & Master Archive
* **Decision**: Append-only Date/Hour Partitioned JSONL storage (`data/batch/dt=YYYY-MM-DD/hr=HH/`) with an idempotent Python Batch Recomputation Engine.
* **Justification**:
  * Fulfills the Lambda master dataset requirement locally without requiring AWS S3 or incurring cloud costs.
  * Recomputing an hour removes duplicate `event_id` records and replaces that hour's batch view atomically, guaranteeing 100% idempotency.

### 3.5 Serving Store
* **Decision**: PostgreSQL 15.7.
* **Justification**:
  * Full relational support for SQL views combining speed and batch tables.
  * Native UUID support, ACID transactions, and high-performance indexing on `(window_start, entity_key)`.
  * Out-of-the-box compatibility with Apache Superset.

### 3.6 BI & Dashboarding
* **Decision**: Apache Superset 4.0.2 (`http://localhost:8088`).
* **Justification**:
  * Enterprise-grade SQL dashboard with native auto-refresh intervals and no connector licensing issues.

---

## 4. Lambda Architecture Design Checklist

### 1. Split-Write Fault Tolerance
* **Failure Scenario A: Local Batch Target succeeds, Kafka fails**:
  * The producer buffers failed Kafka records in an in-memory queue with exponential backoff retries.
  * If Kafka remains unreachable, the event is permanently preserved in the append-only master archive. During the next batch run, the batch processor will recompute this historical period, ensuring no data loss occurs in the authoritative view.
* **Failure Scenario B: Kafka succeeds, Batch Target fails**:
  * The producer writes uncommitted batch records to a local emergency disk buffer (`data/batch/dlq/`).
* **Detection & Reconciliation**:
  * The producer exposes metric counters (`kafka_sent`, `kafka_failed`, `batch_local_sent`). Reconciliation is verified by comparing `COUNT(DISTINCT event_id)` between the local partition and the Kafka consumption log.

### 2. Semantic Consistency Between Layers
* Both speed and batch layers apply identical threat classification and aggregation logic:
  * **Authentication Burst**: $\ge 5$ failed logins within window.
  * **Resource Enumeration**: $\ge 10$ distinct endpoints probed.
  * **Critical Risk Anomaly**: Any event with $\text{risk\_weight} \ge 9$.
* In the speed layer, this is computed over continuous 1-minute tumbling micro-windows; in the batch layer, it is computed over the consolidated master partition, eliminating duplicate event IDs.

### 3. Serving Layer Boundary & Deduplication
To prevent double counting at the time boundary between batch and speed layers, the serving store maintains an authoritative watermark in `batch_sync_metadata`:

$$\text{Boundary Filter:} \quad \begin{cases} \text{Batch View:} & \text{window\_start} < T_{\text{cutoff}} \\ \text{Speed View:} & \text{window\_start} \ge T_{\text{cutoff}} \end{cases}$$

```sql
CREATE OR REPLACE VIEW v_merged_threat_analytics AS
WITH current_watermark AS (
    SELECT COALESCE(MAX(last_batch_cutoff_time), '2000-01-01 00:00:00+00'::timestamptz) AS cutoff
    FROM batch_sync_metadata
    WHERE status = 'SUCCESS'
)
SELECT
    b.window_start, b.window_end, b.entity_key, b.source_type,
    b.total_events, b.failed_auth_count, b.high_risk_event_count,
    b.avg_risk_weight, b.distinct_resources_accessed, b.detected_attack_types,
    'BATCH' AS layer_source
FROM batch_threat_metrics b, current_watermark w
WHERE b.window_start < w.cutoff

UNION ALL

SELECT
    s.window_start, s.window_end, s.entity_key, s.source_type,
    s.total_events, s.failed_auth_count, s.high_risk_event_count,
    s.avg_risk_weight, s.distinct_resources_accessed, s.detected_attack_types,
    'SPEED' AS layer_source
FROM speed_threat_metrics s, current_watermark w
WHERE s.window_start >= w.cutoff;
```

**Boundary Behavior**: When the batch job completes an hourly partition up to $T_{\text{cutoff}}$, it updates `batch_sync_metadata`. The view immediately switches to the batch table for historical data and uses the speed table exclusively for the recent interval. **Zero events are double counted**.

---

## 5. How to Run Locally on Your Laptop

### Option A: Using the Interactive Local Runner
Run either PowerShell or Command Prompt script:
* **PowerShell**: `.\run_local.ps1`
* **Command Prompt**: `.\run_local.bat`

Select options from the interactive menu:
1. `1`: Run quick local verification test.
2. `2`: Start all containers via Docker Compose.
3. `3`: Start live producer (50 eps with split-write).
4. `4`: Start speed layer stream processor.
5. `5`: Run batch recomputation job.

---

### Option B: Running the Full Stack with Docker Compose
Make sure **Docker Desktop** is running on your laptop, then execute:

```bash
docker-compose up -d --build
```
Inspect the containers:
```bash
docker-compose ps
```

Access Apache Superset in your browser:
* **URL**: `http://localhost:8088`
* **Username**: `admin`
* **Password**: `Admin123!Safe`

To build the 3 dashboard charts, paste the pre-written SQL queries from `dashboard/dashboard_queries.sql`.

---

## 6. Demonstration Runbook (15-Minute Video Walkthrough)

1. **Stack Initialization (0:00 - 3:00)**:
   * Show `docker-compose ps` with Kafka, PostgreSQL, Streaming, Batch Scheduler, Producer, and Superset all running locally.
2. **Data Streaming & Speed Layer (3:00 - 7:00)**:
   * Show live events being emitted at 50 eps in producer logs.
   * Query PostgreSQL `speed_threat_metrics` and `speed_security_alerts` updating in real-time.
   * Show Superset live dashboard charts auto-refreshing.
3. **Lambda Distinguishing Feature: Batch Run & Boundary Reconciliation (7:00 - 12:00)**:
   * Trigger a batch recomputation run:
     ```bash
     docker-compose exec batch-scheduler python batch_processor.py
     ```
   * Show that duplicate events are eliminated.
   * Show `batch_sync_metadata` advancing `last_batch_cutoff_time`.
   * Query `v_merged_threat_analytics`: demonstrate that the historical range seamlessly transitions from `SPEED` to `BATCH` layer source with **zero duplicate counts**.
4. **Resilience & Fault Injection (12:00 - 15:00)**:
   * Inject 15% duplicates and 15% late events:
     ```bash
     docker-compose exec producer python kafka_producer.py --rate 100 --duplicate-rate 0.15 --late-rate 0.15
     ```
   * Show watermarking dropping events beyond the allowed lateness while the batch layer cleans duplicates.
