import argparse
import io
import json
import os
import sys
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from kafka import KafkaProducer

# Import the synthetic event generator
sys.path.append(str(Path(__file__).resolve().parent))
from synthetic_event_generator import LiveStreamGenerator

# ==========================================
# HONEYTRAP - ADVANCED KAFKA & SPLIT-WRITE PRODUCER
# Version: 2.0 (Lambda Dual-Path Engine)
# ==========================================

DEFAULT_INPUT_FILE = Path(__file__).resolve().parent.parent / "data" / "raw" / "honeypot_events.jsonl"
LOCAL_BATCH_DIR = Path(__file__).resolve().parent.parent / "data" / "batch"

# Statistics
stats = {
    "kafka_sent": 0,
    "kafka_failed": 0,
    "s3_sent": 0,
    "s3_failed": 0,
    "batch_local_sent": 0,
    "duplicates_emitted": 0,
    "late_events_emitted": 0
}


def on_kafka_success(record_metadata):
    stats["kafka_sent"] += 1
    if stats["kafka_sent"] % 500 == 0:
        print(f"[Kafka] Delivered {stats['kafka_sent']} events (Partition {record_metadata.partition})")


def on_kafka_error(exception):
    stats["kafka_failed"] += 1
    print(f"[Kafka ERROR] Delivery failed: {exception}")


class SplitWriter:
    """
    Handles writing the batch master dataset partitioned by dt=YYYY-MM-DD/hr=HH.
    Buffers events in memory and flushes periodically to S3 and/or local storage.
    """
    def __init__(self, s3_bucket=None, write_to_s3=False, buffer_size=300, flush_interval=30.0):
        self.s3_bucket = s3_bucket
        self.write_to_s3 = write_to_s3
        self.buffer_size = buffer_size
        self.flush_interval = flush_interval
        self.last_flush = time.time()
        self.buffer = defaultdict(list)
        self.s3_client = None

        if self.write_to_s3 and self.s3_bucket:
            try:
                import boto3
                self.s3_client = boto3.client(
                    "s3",
                    aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID"),
                    aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY"),
                    aws_session_token=os.environ.get("AWS_SESSION_TOKEN")
                )
                print(f"[SplitWriter] S3 writing enabled for bucket: {self.s3_bucket}")
            except Exception as e:
                print(f"[SplitWriter WARNING] Failed to initialize S3 client: {e}. Falling back to local batch target.")

    def add_event(self, event):
        # Determine partition based on event_time: dt=YYYY-MM-DD/hr=HH
        try:
            event_dt = datetime.fromisoformat(event["event_time"])
        except Exception:
            event_dt = datetime.now(timezone.utc)

        partition = f"dt={event_dt.strftime('%Y-%m-%d')}/hr={event_dt.strftime('%H')}"
        self.buffer[partition].append(event)

        # Trigger flush if buffer threshold or time threshold exceeded
        total_buffered = sum(len(records) for records in self.buffer.values())
        if total_buffered >= self.buffer_size or (time.time() - self.last_flush) >= self.flush_interval:
            self.flush()

    def flush(self):
        if not self.buffer:
            return

        timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        batch_id = uuid.uuid4().hex[:8]

        for partition, events in list(self.buffer.items()):
            if not events:
                continue

            content = "\n".join(json.dumps(e) for e in events) + "\n"
            filename = f"events_{timestamp_str}_{batch_id}.jsonl"

            # 1. Local append-only master archive
            part_dir = LOCAL_BATCH_DIR / partition
            part_dir.mkdir(parents=True, exist_ok=True)
            local_path = part_dir / filename
            try:
                with open(local_path, "w", encoding="utf-8") as f:
                    f.write(content)
                stats["batch_local_sent"] += len(events)
            except Exception as e:
                print(f"[SplitWriter ERROR] Local batch write failed for {local_path}: {e}")

            # 2. S3 Master archive (if enabled)
            if self.s3_client and self.s3_bucket:
                s3_key = f"raw/{partition}/{filename}"
                try:
                    self.s3_client.put_object(
                        Bucket=self.s3_bucket,
                        Key=s3_key,
                        Body=content.encode("utf-8")
                    )
                    stats["s3_sent"] += len(events)
                except Exception as e:
                    stats["s3_failed"] += len(events)
                    print(f"[SplitWriter ERROR] S3 write failed for {s3_key}: {e}")

        self.buffer.clear()
        self.last_flush = time.time()


def main():
    parser = argparse.ArgumentParser(description="HoneyTrap Kafka & Split-Write Producer")
    parser.add_argument("--rate", type=float, default=float(os.environ.get("PRODUCE_RATE", 50.0)),
                        help="Events per second (default: 50.0)")
    parser.add_argument("--mode", choices=["live", "file"], default=os.environ.get("PRODUCE_MODE", "live"),
                        help="Mode: 'live' continuous generation or 'file' replay from dataset")
    parser.add_argument("--input-file", type=str, default=str(DEFAULT_INPUT_FILE),
                        help="Input dataset path for 'file' mode")
    parser.add_argument("--max-events", type=int, default=int(os.environ.get("MAX_EVENTS", 0)),
                        help="Max events to generate (0 for infinite in live mode)")
    parser.add_argument("--bootstrap-servers", type=str,
                        default=os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092"),
                        help="Kafka bootstrap servers")
    parser.add_argument("--topic", type=str, default=os.environ.get("TOPIC", "honeypot_events"),
                        help="Kafka destination topic")
    parser.add_argument("--split-write", action="store_true",
                        default=os.environ.get("SPLIT_WRITE", "true").lower() in ("true", "1", "yes"),
                        help="Enable Lambda split-write to batch storage")
    parser.add_argument("--s3-bucket", type=str, default=os.environ.get("S3_BUCKET", ""),
                        help="S3 bucket for batch target")
    parser.add_argument("--duplicate-rate", type=float,
                        default=float(os.environ.get("DUPLICATE_RATE", 0.05)),
                        help="Fraction of duplicate events emitted (e.g. 0.05 = 5%%)")
    parser.add_argument("--late-rate", type=float,
                        default=float(os.environ.get("LATE_RATE", 0.05)),
                        help="Fraction of late events emitted (e.g. 0.05 = 5%%)")
    parser.add_argument("--late-seconds", type=int,
                        default=int(os.environ.get("LATE_SECONDS", 300)),
                        help="Seconds by which late events lag (default: 300)")

    args = parser.parse_args()

    print("======================================================")
    print("          HONEYTRAP LAMBDA SPLIT-WRITE PRODUCER       ")
    print("======================================================")
    print(f"Target Rate        : {args.rate} events/sec")
    print(f"Execution Mode     : {args.mode}")
    print(f"Kafka Bootstrap    : {args.bootstrap_servers}")
    print(f"Kafka Topic        : {args.topic}")
    print(f"Split-Write        : {args.split_write}")
    print(f"S3 Bucket          : {args.s3_bucket or 'None (using local partitioned storage)'}")
    print(f"Duplicate Rate     : {args.duplicate_rate * 100:.1f}%")
    print(f"Late Event Rate    : {args.late_rate * 100:.1f}% (lag: {args.late_seconds}s)")
    print("======================================================\n")

    # Connect to Kafka
    print("Connecting to Kafka...")
    producer = None
    retry_count = 0
    while retry_count < 10 and producer is None:
        try:
            producer = KafkaProducer(
                bootstrap_servers=args.bootstrap_servers,
                key_serializer=lambda k: k.encode("utf-8") if isinstance(k, str) else k,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks="all",
                retries=5,
                linger_ms=10,
                compression_type="gzip"
            )
            print("Kafka connection established successfully!")
        except Exception as e:
            retry_count += 1
            print(f"Connection attempt {retry_count}/10 failed: {e}. Retrying in 3 seconds...")
            time.sleep(3)

    if not producer:
        print("[CRITICAL] Could not connect to Kafka. Check if Kafka container is running.")
        sys.exit(1)

    # Initialize SplitWriter for Batch Target
    split_writer = None
    if args.split_write:
        split_writer = SplitWriter(
            s3_bucket=args.s3_bucket,
            write_to_s3=bool(args.s3_bucket),
            buffer_size=250,
            flush_interval=15.0
        )

    stream_gen = LiveStreamGenerator(
        duplicate_rate=args.duplicate_rate,
        late_rate=args.late_rate,
        late_seconds=args.late_seconds
    )

    interval = 1.0 / max(1.0, args.rate)
    total_emitted = 0

    try:
        if args.mode == "live":
            print(f"Starting continuous live event emission at {args.rate} events/s...")
            while True:
                start_loop = time.time()
                event = stream_gen.next_event()

                # 1. Send to Kafka (Speed Layer)
                producer.send(
                    args.topic,
                    key=event["entity_key"],
                    value=event
                ).add_callback(on_kafka_success).add_errback(on_kafka_error)

                # 2. Send to Split-Writer (Batch Layer Target)
                if split_writer:
                    split_writer.add_event(event)

                total_emitted += 1
                if args.max_events and total_emitted >= args.max_events:
                    print(f"Reached max events limit ({args.max_events}). Stopping.")
                    break

                elapsed = time.time() - start_loop
                sleep_time = interval - elapsed
                if sleep_time > 0:
                    time.sleep(sleep_time)

        elif args.mode == "file":
            input_file = Path(args.input_file)
            if not input_file.exists():
                raise FileNotFoundError(f"Dataset file not found: {input_file}")

            print(f"Replaying dataset from {input_file} at {args.rate} events/s...")
            with open(input_file, "r", encoding="utf-8") as f:
                for line in f:
                    start_loop = time.time()
                    event = json.loads(line)

                    # Send to Kafka
                    producer.send(
                        args.topic,
                        key=event["entity_key"],
                        value=event
                    ).add_callback(on_kafka_success).add_errback(on_kafka_error)

                    # Split-write
                    if split_writer:
                        split_writer.add_event(event)

                    total_emitted += 1
                    if args.max_events and total_emitted >= args.max_events:
                        break

                    elapsed = time.time() - start_loop
                    sleep_time = interval - elapsed
                    if sleep_time > 0:
                        time.sleep(sleep_time)

    except KeyboardInterrupt:
        print("\nProducer interrupted by user.")
    finally:
        print("Flushing buffers...")
        if producer:
            producer.flush()
            producer.close()
        if split_writer:
            split_writer.flush()

        print("\n======================================================")
        print("                 PRODUCER FINAL METRICS               ")
        print("======================================================")
        print(f"Total Events Processed: {total_emitted}")
        print(f"Kafka Delivered       : {stats['kafka_sent']}")
        print(f"Kafka Failed          : {stats['kafka_failed']}")
        print(f"Local Batch Partitioned: {stats['batch_local_sent']}")
        print(f"S3 Master Archive Sent: {stats['s3_sent']}")
        print("======================================================")


if __name__ == "__main__":
    main()
