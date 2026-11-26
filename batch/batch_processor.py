import argparse
import io
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import psycopg2
from psycopg2.extras import execute_values

sys.path.append(str(Path(__file__).resolve().parent))
from batch_analytics import deduplicate_events, compute_batch_aggregates

# =========================================================================
# HONEYTRAP - BATCH LAYER RECOMPUTATION ENGINE
# Idempotent Hourly Historical Recomputation & Lambda Watermark Sync
# =========================================================================

LOCAL_BATCH_DIR = Path(__file__).resolve().parent.parent / "data" / "batch"
RAW_DATASET_FILE = Path(__file__).resolve().parent.parent / "data" / "raw" / "honeypot_events.jsonl"

PG_HOST = os.environ.get("POSTGRES_HOST", "localhost")
PG_PORT = int(os.environ.get("POSTGRES_PORT", 5432))
PG_DB = os.environ.get("POSTGRES_DB", "analytics_db")
PG_USER = os.environ.get("POSTGRES_USER", "data_engineer")
PG_PASS = os.environ.get("POSTGRES_PASSWORD", "change-me")

S3_BUCKET = os.environ.get("S3_BUCKET", "")


def get_db_connection():
    retry_count = 0
    while retry_count < 10:
        try:
            conn = psycopg2.connect(
                host=PG_HOST,
                port=PG_PORT,
                dbname=PG_DB,
                user=PG_USER,
                password=PG_PASS
            )
            conn.autocommit = True
            return conn
        except Exception as e:
            retry_count += 1
            print(f"[Batch Layer] PostgreSQL attempt {retry_count}/10 failed: {e}. Retrying in 3s...")
            time.sleep(3)
    raise RuntimeError("Failed to connect to PostgreSQL serving database.")


def fetch_events_from_local_partition(partition_path: Path):
    events = []
    if not partition_path.exists():
        return events

    for file_path in partition_path.glob("*.jsonl"):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        events.append(json.loads(line))
        except Exception as e:
            print(f"[Batch Layer WARNING] Error reading {file_path}: {e}")
    return events


def fetch_events_from_s3_partition(s3_client, bucket: str, partition_prefix: str):
    events = []
    if not s3_client or not bucket:
        return events

    try:
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=partition_prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.endswith(".jsonl"):
                    response = s3_client.get_object(Bucket=bucket, Key=key)
                    content = response["Body"].read().decode("utf-8")
                    for line in content.splitlines():
                        if line.strip():
                            events.append(json.loads(line))
    except Exception as e:
        print(f"[Batch Layer ERROR] Failed to fetch S3 partition {partition_prefix}: {e}")
    return events


def run_batch_job(target_partition=None):
    job_id = f"batch_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    start_time = time.time()
    conn = get_db_connection()

    print(f"\n[Batch Layer] Starting batch job: {job_id}")

    # Determine partition to process
    if target_partition:
        # e.g., dt=2026-11-23/hr=12
        partition_str = target_partition
    else:
        # Default to the most recently completed UTC hour so live SPEED windows are never shadowed
        target_dt = datetime.now(timezone.utc) - timedelta(hours=1)
        partition_str = f"dt={target_dt.strftime('%Y-%m-%d')}/hr={target_dt.strftime('%H')}"

    print(f"[Batch Layer] Processing partition: {partition_str}")

    # Parse partition window bounds
    try:
        parts = partition_str.split("/")
        dt_val = parts[0].split("=")[1]
        hr_val = parts[1].split("=")[1]
        window_start = datetime.strptime(f"{dt_val} {hr_val}:00:00", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        window_end = window_start + timedelta(hours=1)
    except Exception:
        window_start = datetime.now(timezone.utc) - timedelta(hours=1)
        window_end = datetime.now(timezone.utc)

    # 1. Read events from S3 or local partition
    raw_events = []
    s3_client = None
    if S3_BUCKET:
        try:
            import boto3
            s3_client = boto3.client(
                "s3",
                aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID"),
                aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY"),
                aws_session_token=os.environ.get("AWS_SESSION_TOKEN")
            )
            raw_events.extend(fetch_events_from_s3_partition(s3_client, S3_BUCKET, f"raw/{partition_str}"))
        except Exception as e:
            print(f"[Batch Layer] S3 fetch skipped: {e}")

    # Also check local partition
    local_part_path = LOCAL_BATCH_DIR / partition_str
    local_events = fetch_events_from_local_partition(local_part_path)
    raw_events.extend(local_events)

    # Fallback to master raw file if partitioned files empty (e.g. initial demo)
    if not raw_events and RAW_DATASET_FILE.exists():
        print(f"[Batch Layer] No partitioned files in {partition_str}. Reading from master dataset {RAW_DATASET_FILE}...")
        with open(RAW_DATASET_FILE, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    raw_events.append(json.loads(line))

    if not raw_events:
        print(f"[Batch Layer] No events found for partition {partition_str}. Nothing to process.")
        conn.close()
        return

    print(f"[Batch Layer] Loaded {len(raw_events)} raw events.")

    # 2. Idempotency Step: Deduplicate records by event_id
    deduped_events = deduplicate_events(raw_events)
    print(f"[Batch Layer] Deduplication reduced {len(raw_events)} -> {len(deduped_events)} unique records.")

    # 3. Compute Authoritative Aggregates
    batch_records = compute_batch_aggregates(deduped_events, job_id, window_start, window_end)
    print(f"[Batch Layer] Computed {len(batch_records)} aggregated entity metrics.")

    # 4. Idempotently write to batch_threat_metrics
    # Delete existing rows for this window, then insert fresh rows (guarantees 100% idempotency)
    delete_sql = "DELETE FROM batch_threat_metrics WHERE window_start = %s AND window_end = %s;"
    insert_sql = """
    INSERT INTO batch_threat_metrics (
        window_start, window_end, entity_key, source_type,
        total_events, failed_auth_count, high_risk_event_count,
        avg_risk_weight, distinct_resources_accessed, detected_attack_types,
        batch_job_id
    ) VALUES %s
    ON CONFLICT (window_start, entity_key, source_type) DO UPDATE SET
        total_events = EXCLUDED.total_events,
        failed_auth_count = EXCLUDED.failed_auth_count,
        high_risk_event_count = EXCLUDED.high_risk_event_count,
        avg_risk_weight = EXCLUDED.avg_risk_weight,
        distinct_resources_accessed = EXCLUDED.distinct_resources_accessed,
        detected_attack_types = EXCLUDED.detected_attack_types,
        batch_job_id = EXCLUDED.batch_job_id,
        computed_at = CURRENT_TIMESTAMP;
    """

    duration = round(time.time() - start_time, 2)
    with conn.cursor() as cur:
        # Atomic transaction
        cur.execute(delete_sql, (window_start, window_end))
        if batch_records:
            execute_values(cur, insert_sql, batch_records)

        # 5. Update Batch Cutoff Metadata (advances Lambda boundary, never past current time)
        now_minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)
        cutoff_time = min(window_end, now_minute)
        meta_sql = """
        INSERT INTO batch_sync_metadata (
            batch_job_id, last_batch_cutoff_time, records_processed,
            status, execution_duration_sec, completed_at
        ) VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP);
        """
        cur.execute(meta_sql, (
            job_id,
            cutoff_time,
            len(deduped_events),
            'SUCCESS',
            duration
        ))

    conn.close()
    print(f"[Batch Layer] Job {job_id} completed successfully in {duration}s!")
    print(f"[Batch Layer] New authoritative cutoff timestamp: {cutoff_time.isoformat()}")


def main():
    parser = argparse.ArgumentParser(description="HoneyTrap Batch Layer Processor")
    parser.add_argument("--partition", type=str, default="",
                        help="Target partition e.g. dt=2026-11-23/hr=18 (defaults to current hour)")
    parser.add_argument("--scheduler", action="store_true",
                        default=False,
                        help="Run in continuous scheduled loop")
    parser.add_argument("--interval", type=int,
                        default=int(os.environ.get("BATCH_INTERVAL_SECONDS", 3600)),
                        help="Schedule interval in seconds (default: 3600)")

    args = parser.parse_args()

    if args.scheduler:
        print(f"[Batch Scheduler] Running continuously every {args.interval} seconds...")
        while True:
            try:
                run_batch_job(args.partition or None)
            except Exception as e:
                print(f"[Batch Scheduler ERROR] Job execution failed: {e}")
            time.sleep(args.interval)
    else:
        run_batch_job(args.partition or None)


if __name__ == "__main__":
    main()
