import json
import os
import uuid
from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from kafka import KafkaProducer
import uvicorn

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC = os.environ.get("TOPIC", "honeypot_events")
API_PORT = int(os.environ.get("API_DECOY_PORT", 8000))

app = FastAPI(title="HoneyTrap API Decoy")

producer = None
try:
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8")
    )
except Exception as e:
    print(f"[API Decoy WARNING] Kafka unavailable ({e}). Running in logging mode.")


def log_attack(request: Request, action: str, outcome: str, resource: str, risk: int):
    client_ip = request.client.host if request.client else "unknown"
    event = {
        "event_id": str(uuid.uuid4()),
        "event_time": datetime.now(timezone.utc).isoformat(),
        "ingest_time": datetime.now(timezone.utc).isoformat(),
        "source_type": "api",
        "decoy_id": "api_01",
        "entity_key": client_ip,
        "session_id": f"session_{uuid.uuid4().hex[:12]}",
        "event_type": "api_access",
        "action": action,
        "outcome": outcome,
        "resource_id": resource,
        "risk_weight": risk,
        "bytes_transferred": 2048,
        "response_time_ms": 18.0,
        "schema_version": "1.0",
        "test_run_id": "live_decoy"
    }

    if producer:
        try:
            producer.send(TOPIC, key=client_ip.encode("utf-8"), value=event)
        except Exception:
            pass
    print(f"[API DECOY TRAP] {client_ip} -> {action} {resource} ({outcome}) [Risk: {risk}]")


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def catch_all_api(request: Request, path: str):
    full_path = f"/{path}"
    # Calculate risk based on endpoint probe
    if any(k in full_path for k in ["admin", "config", "settings", "env", "key", "secret"]):
        risk = 9
        action = "unauthorized_request"
    elif any(k in full_path for k in ["user", "order", "product"]):
        risk = 6
        action = "resource_access"
    else:
        risk = 5
        action = "endpoint_scan"

    log_attack(request, action, "success" if request.method == "GET" else "failure", full_path, risk)
    return JSONResponse(
        status_code=200 if request.method == "GET" else 403,
        content={"status": "mock_response", "endpoint": full_path, "timestamp": datetime.now(timezone.utc).isoformat()}
    )


if __name__ == "__main__":
    print(f"[API Decoy] Starting on port {API_PORT}...")
    uvicorn.run(app, host="0.0.0.0", port=API_PORT)
