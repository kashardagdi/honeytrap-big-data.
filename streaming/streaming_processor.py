import json
import os
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from kafka import KafkaConsumer
import psycopg2
from psycopg2.extras import execute_values

sys.path.append(str(Path(__file__).resolve().parent))
from streaming_analytics import ThreatDetector, compute_window_bounds

# =========================================================================
# HONEYTRAP - SPEED LAYER STREAMING PROCESSOR
# Continuous Event-Time Windowing & Real-Time Alert Engine
# =========================================================================

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC = os.environ.get("TOPIC", "honeypot_events")
CONSUMER_GROUP = os.environ.get("CONSUMER_GROUP", "honeytrap-speed-consumer")

PG_HOST = os.environ.get("POSTGRES_HOST", "localhost")
PG_PORT = int(os.environ.get("POSTGRES_PORT", 5432))
PG_DB = os.environ.get("POSTGRES_DB", "analytics_db")
PG_USER = os.environ.get("POSTGRES_USER", "data_engineer")
PG_PASS = os.environ.get("POSTGRES_PASSWORD", "change-me")

WINDOW_SECONDS = int(os.environ.get("WINDOW_SECONDS", 60))
ALLOWED_LATENESS_SECONDS = int(os.environ.get("ALLOWED_LATENESS_SECONDS", 180))
FLUSH_INTERVAL = float(os.environ.get("FLUSH_INTERVAL", 10.0))


def get_db_connection():
    retry_count = 0
    while retry_count < 15:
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
            print(f"[Speed Layer] PostgreSQL connection attempt {retry_count}/15 failed: {e}. Retrying...")
            time.sleep(3)
    raise RuntimeError("Failed to connect to PostgreSQL serving layer.")


def get_kafka_consumer():
    retry_count = 0
    while retry_count < 15:
        try:
            consumer = KafkaConsumer(
                TOPIC,
                bootstrap_servers=KAFKA_BOOTSTRAP,
                group_id=CONSUMER_GROUP,
                auto_offset_reset="latest",
                enable_auto_commit=True,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                consumer_timeout_ms=1000
            )
            print(f"[Speed Layer] Connected to Kafka topic '{TOPIC}' successfully.")
            return consumer
        except Exception as e:
            retry_count += 1
            print(f"[Speed Layer] Kafka consumer attempt {retry_count}/15 failed: {e}. Retrying...")
            time.sleep(3)
    raise RuntimeError("Failed to connect to Kafka message broker.")


class SpeedLayerProcessor:
    def __init__(self):
        self.conn = get_db_connection()
        self.consumer = get_kafka_consumer()
        self.window_buffer = defaultdict(lambda: defaultdict(list))
        # key: (window_start, window_end) -> (entity_key, source_type) -> [events]
        self.max_event_time = datetime.min.replace(tzinfo=timezone.utc)
        self.last_flush = time.time()
        self.processed_count = 0
        self.late_dropped_count = 0

    def parse_event_time(self, event):
        try:
            return datetime.fromisoformat(event["event_time"])
        except Exception:
            return datetime.now(timezone.utc)

    def process_event(self, event):
        event_dt = self.parse_event_time(event)
        if event_dt.tzinfo is None:
            event_dt = event_dt.replace(tzinfo=timezone.utc)

        # Update watermark tracking
        if event_dt > self.max_event_time:
            self.max_event_time = event_dt

        watermark = self.max_event_time - timedelta(seconds=ALLOWED_LATENESS_SECONDS)

        # Drop events older than allowed lateness (watermark threshold)
        if event_dt < watermark:
            self.late_dropped_count += 1
            return

        w_start, w_end = compute_window_bounds(event_dt, WINDOW_SECONDS)
        entity_key = event.get("entity_key", "unknown")
        source_type = event.get("source_type", "unknown")

        self.window_buffer[(w_start, w_end)][(entity_key, source_type)].append(event)
        self.processed_count += 1

    def flush_to_postgres(self, force=False):
        now = time.time()
        if not force and (now - self.last_flush) < FLUSH_INTERVAL:
            return

        if not self.window_buffer:
            self.last_flush = now
            return

        watermark = self.max_event_time - timedelta(seconds=ALLOWED_LATENESS_SECONDS)
        windows_to_flush = list(self.window_buffer.keys())

        metrics_records = []
        alert_records = []

        for (w_start, w_end) in windows_to_flush:
            entity_groups = self.window_buffer[(w_start, w_end)]

            for (entity_key, source_type), events in list(entity_groups.items()):
                if not events:
                    continue

                total_events = len(events)
                failed_auth = sum(1 for e in events if e.get("outcome") == "failure" and "login" in str(e.get("action", "")))
                high_risk = sum(1 for e in events if e.get("risk_weight", 0) >= 7)
                avg_risk = round(sum(e.get("risk_weight", 0) for e in events) / float(total_events), 2)
                distinct_resources = len(set(e.get("resource_id", "") for e in events))

                detected_attacks, alerts = ThreatDetector.evaluate_window(events)
                attacks_str = ",".join(detected_attacks)

                metrics_records.append((
                    w_start,
                    w_end,
                    entity_key,
                    source_type,
                    total_events,
                    failed_auth,
                    high_risk,
                    avg_risk,
                    distinct_resources,
                    attacks_str
                ))

                for al in alerts:
                    alert_records.append((
                        al["alert_time"],
                        al["entity_key"],
                        al["threat_category"],
                        al["severity"],
                        al["description"],
                        al["source_type"],
                        al["trigger_count"]
                    ))

            # Evict completely if window has fully closed past watermark
            if w_end < watermark or force:
                del self.window_buffer[(w_start, w_end)]

        if metrics_records:
            upsert_sql = """
            INSERT INTO speed_threat_metrics (
                window_start, window_end, entity_key, source_type,
                total_events, failed_auth_count, high_risk_event_count,
                avg_risk_weight, distinct_resources_accessed, detected_attack_types
            ) VALUES %s
            ON CONFLICT (window_start, entity_key, source_type) DO UPDATE SET
                total_events = speed_threat_metrics.total_events + EXCLUDED.total_events,
                failed_auth_count = speed_threat_metrics.failed_auth_count + EXCLUDED.failed_auth_count,
                high_risk_event_count = speed_threat_metrics.high_risk_event_count + EXCLUDED.high_risk_event_count,
                avg_risk_weight = ROUND((speed_threat_metrics.avg_risk_weight + EXCLUDED.avg_risk_weight) / 2.0, 2),
                distinct_resources_accessed = GREATEST(speed_threat_metrics.distinct_resources_accessed, EXCLUDED.distinct_resources_accessed),
                detected_attack_types = EXCLUDED.detected_attack_types,
                updated_at = CURRENT_TIMESTAMP;
            """
            try:
                with self.conn.cursor() as cur:
                    execute_values(cur, upsert_sql, metrics_records)

                if alert_records:
                    alert_sql = """
                    INSERT INTO speed_security_alerts (
                        alert_time, entity_key, threat_category, severity,
                        description, source_type, trigger_count
                    ) VALUES %s;
                    """
                    with self.conn.cursor() as cur:
                        execute_values(cur, alert_sql, alert_records)

                print(f"[Speed Layer] Flushed {len(metrics_records)} metrics & {len(alert_records)} alerts to PostgreSQL.")
            except Exception as e:
                print(f"[Speed Layer ERROR] Database flush failed: {e}")
                # Reconnect on error
                try:
                    self.conn = get_db_connection()
                except Exception:
                    pass

        self.last_flush = now

    def run(self):
        print("======================================================")
        print("     HONEYTRAP SPEED LAYER (STREAM PROCESSOR)         ")
        print("======================================================")
        print(f"Window Size      : {WINDOW_SECONDS}s tumbling windows")
        print(f"Allowed Lateness : {ALLOWED_LATENESS_SECONDS}s watermark delay")
        print(f"Postgres Target  : {PG_HOST}:{PG_PORT}/{PG_DB}")
        print("Listening for incoming Kafka events...\n")

        try:
            while True:
                messages = self.consumer.poll(timeout_ms=500, max_records=200)
                for topic_partition, record_list in messages.items():
                    for record in record_list:
                        self.process_event(record.value)

                self.flush_to_postgres()
        except KeyboardInterrupt:
            print("\n[Speed Layer] Interrupted by user. Finalizing...")
        finally:
            self.flush_to_postgres(force=True)
            self.consumer.close()
            self.conn.close()
            print(f"[Speed Layer] Shutdown complete. Processed {self.processed_count} events (Late dropped: {self.late_dropped_count}).")


if __name__ == "__main__":
    processor = SpeedLayerProcessor()
    processor.run()
