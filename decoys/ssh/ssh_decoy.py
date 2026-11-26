import json
import os
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from kafka import KafkaProducer

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC = os.environ.get("TOPIC", "honeypot_events")
SSH_PORT = int(os.environ.get("SSH_DECOY_PORT", 2222))


def emit_event(producer, client_ip, action, outcome, resource):
    event = {
        "event_id": str(uuid.uuid4()),
        "event_time": datetime.now(timezone.utc).isoformat(),
        "ingest_time": datetime.now(timezone.utc).isoformat(),
        "source_type": "ssh",
        "decoy_id": "ssh_01",
        "entity_key": client_ip,
        "session_id": f"session_{uuid.uuid4().hex[:12]}",
        "event_type": "authentication" if "login" in action else "shell_interaction",
        "action": action,
        "outcome": outcome,
        "resource_id": resource,
        "risk_weight": 8 if outcome == "failure" else 5,
        "bytes_transferred": 512,
        "response_time_ms": 45.0,
        "schema_version": "1.0",
        "test_run_id": "live_decoy"
    }

    if producer:
        try:
            producer.send(TOPIC, key=client_ip.encode("utf-8"), value=event)
        except Exception as e:
            print(f"[SSH Decoy] Kafka send error: {e}")
    print(f"[SSH DECOY TRAP] {client_ip} -> {action} ({outcome})")


def handle_client(client_socket, client_address, producer):
    client_ip = client_address[0]
    emit_event(producer, client_ip, "session_open", "success", "/ssh")

    try:
        # Send fake OpenSSH banner
        client_socket.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        client_socket.settimeout(5.0)
        data = client_socket.recv(1024)
        if data:
            emit_event(producer, client_ip, "login_attempt", "failure", "/login")
    except Exception:
        pass
    finally:
        try:
            client_socket.close()
        except Exception:
            pass


def main():
    print(f"[SSH Decoy] Starting decoy listener on port {SSH_PORT}...")
    producer = None
    try:
        producer = KafkaProducer(
            bootstrap_servers=KAFKA_BOOTSTRAP,
            value_serializer=lambda v: json.dumps(v).encode("utf-8")
        )
    except Exception as e:
        print(f"[SSH Decoy WARNING] Kafka unavailable ({e}). Running in log-only mode.")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", SSH_PORT))
    server.listen(10)

    try:
        while True:
            client_sock, client_addr = server.accept()
            t = threading.Thread(target=handle_client, args=(client_sock, client_addr, producer))
            t.daemon = True
            t.start()
    except KeyboardInterrupt:
        print("\n[SSH Decoy] Stopping...")
    finally:
        server.close()


if __name__ == "__main__":
    main()
