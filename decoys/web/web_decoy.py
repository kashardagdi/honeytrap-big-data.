import json
import os
import uuid
from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from kafka import KafkaProducer
import uvicorn

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC = os.environ.get("TOPIC", "honeypot_events")
WEB_PORT = int(os.environ.get("WEB_DECOY_PORT", 8080))

app = FastAPI(title="HoneyTrap Web Decoy")

producer = None
try:
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8")
    )
except Exception as e:
    print(f"[Web Decoy WARNING] Kafka unavailable ({e}). Running in logging mode.")


def log_attack(request: Request, action: str, outcome: str, resource: str, risk: int):
    client_ip = request.client.host if request.client else "unknown"
    event = {
        "event_id": str(uuid.uuid4()),
        "event_time": datetime.now(timezone.utc).isoformat(),
        "ingest_time": datetime.now(timezone.utc).isoformat(),
        "source_type": "web",
        "decoy_id": "web_01",
        "entity_key": client_ip,
        "session_id": f"session_{uuid.uuid4().hex[:12]}",
        "event_type": "web_access",
        "action": action,
        "outcome": outcome,
        "resource_id": resource,
        "risk_weight": risk,
        "bytes_transferred": 1024,
        "response_time_ms": 32.5,
        "schema_version": "1.0",
        "test_run_id": "live_decoy"
    }

    if producer:
        try:
            producer.send(TOPIC, key=client_ip.encode("utf-8"), value=event)
        except Exception:
            pass
    print(f"[WEB DECOY TRAP] {client_ip} -> {action} {resource} ({outcome}) [Risk: {risk}]")


@app.get("/login", response_class=HTMLResponse)
async def fake_login_page(request: Request):
    log_attack(request, "page_view", "success", "/login", 3)
    return "<html><body><h2>Corporate Portal Login</h2><form method='post'><input name='u'/><input type='password' name='p'/><button>Sign In</button></form></body></html>"


@app.post("/login")
async def fake_login_submit(request: Request):
    log_attack(request, "login_attempt", "failure", "/login", 8)
    return JSONResponse(status_code=401, content={"error": "Invalid administrative credentials"})


@app.get("/admin")
@app.get("/admin/users")
@app.get("/admin/settings")
async def fake_admin(request: Request):
    log_attack(request, "admin_page_access", "failure", request.url.path, 9)
    return JSONResponse(status_code=403, content={"error": "Access Denied. IP address logged."})


@app.get("/robots.txt")
async def fake_robots(request: Request):
    log_attack(request, "directory_access", "success", "/robots.txt", 4)
    return HTMLResponse("User-agent: *\nDisallow: /admin\nDisallow: /database\nDisallow: /backup\n")


@app.get("/backup")
@app.get("/database")
async def fake_sensitive(request: Request):
    log_attack(request, "sensitive_resource_access", "failure", request.url.path, 10)
    return JSONResponse(status_code=403, content={"error": "Access Denied"})


if __name__ == "__main__":
    print(f"[Web Decoy] Starting on port {WEB_PORT}...")
    uvicorn.run(app, host="0.0.0.0", port=WEB_PORT)
