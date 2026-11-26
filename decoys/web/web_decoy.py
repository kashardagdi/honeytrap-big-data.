import json
import os
import socket
import uuid
from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
from kafka import KafkaProducer
import psycopg2
from psycopg2.extras import RealDictCursor
import requests
import uvicorn

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
TOPIC = os.environ.get("TOPIC", "honeypot_events")
WEB_PORT = int(os.environ.get("WEB_DECOY_PORT", 8080))

API_DECOY_HOST = os.environ.get("API_DECOY_HOST", "localhost")
SSH_DECOY_HOST = os.environ.get("SSH_DECOY_HOST", "localhost")

PG_HOST = os.environ.get("POSTGRES_HOST", "localhost")
PG_PORT = int(os.environ.get("POSTGRES_PORT", 5432))
PG_DB = os.environ.get("POSTGRES_DB", "analytics_db")
PG_USER = os.environ.get("POSTGRES_USER", "data_engineer")
PG_PASS = os.environ.get("POSTGRES_PASSWORD", "change-me-secure-password")

app = FastAPI(title="HoneyTrap Web Decoy & Attack Simulator")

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


# =========================================================================
# DECOY TRAP ENDPOINTS
# =========================================================================

@app.get("/login", response_class=HTMLResponse)
async def fake_login_page(request: Request):
    log_attack(request, "page_view", "success", "/login", 3)
    return """
    <html><head><title>Corporate Admin Portal</title>
    <style>body{font-family:Segoe UI,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
    .card{background:#1e293b;padding:32px;border-radius:10px;width:320px;box-shadow:0 10px 25px rgba(0,0,0,.4)}
    input,button{width:100%;padding:10px;margin:8px 0;border-radius:6px;border:1px solid #334155;box-sizing:border-box}
    input{background:#0f172a;color:#fff}button{background:#2563eb;color:#fff;border:none;font-weight:bold;cursor:pointer}</style></head>
    <body><div class='card'><h2>Corporate Portal Login</h2>
    <form method='post'><input name='u' placeholder='Username'/><input type='password' name='p' placeholder='Password'/><button>Sign In</button></form>
    </div></body></html>
    """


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


# =========================================================================
# INTERACTIVE LIVE ATTACK SIMULATOR UI (/simulator)
# =========================================================================

class AttackRequest(BaseModel):
    target: str   # web_bruteforce, web_critical, api_scan, api_secret, ssh_bruteforce, custom
    decoy: str = "web"
    path: str = "/admin"
    count: int = 1


@app.post("/simulator/attack")
def run_simulated_attack(req: AttackRequest):
    """Fires real HTTP/TCP probes at the live decoy containers and returns trap responses."""
    results = []
    count = max(1, min(25, req.count))

    try:
        if req.target == "web_bruteforce":
            for i in range(6):
                r = requests.post(f"http://127.0.0.1:{WEB_PORT}/login", data={"u": "admin", "p": f"pass{i}"}, timeout=5)
                results.append(f"POST /login -> HTTP {r.status_code} {r.text}")
        elif req.target == "web_critical":
            for p in ["/admin", "/database", "/backup"]:
                r = requests.get(f"http://127.0.0.1:{WEB_PORT}{p}", timeout=5)
                results.append(f"GET {p} -> HTTP {r.status_code} {r.text}")
        elif req.target == "api_scan":
            for i in range(1, 13):
                r = requests.get(f"http://{API_DECOY_HOST}:8000/api/scan_endpoint_{i}", timeout=5)
                results.append(f"GET /api/scan_endpoint_{i} -> HTTP {r.status_code}")
        elif req.target == "api_secret":
            for p in ["/api/config", "/api/secret/keys"]:
                r = requests.get(f"http://{API_DECOY_HOST}:8000{p}", timeout=5)
                results.append(f"GET {p} -> HTTP {r.status_code} {r.text}")
        elif req.target == "ssh_bruteforce":
            for i in range(6):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(4.0)
                sock.connect((SSH_DECOY_HOST, 2222))
                banner = sock.recv(128).decode(errors="ignore").strip()
                sock.sendall(f"root:attempt_{i}\r\n".encode())
                sock.close()
                results.append(f"TCP :2222 -> {banner} | Sent root:attempt_{i}")
        elif req.target == "custom":
            clean_path = req.path if req.path.startswith("/") else f"/{req.path}"
            for i in range(count):
                if req.decoy == "web":
                    r = requests.get(f"http://127.0.0.1:{WEB_PORT}{clean_path}", timeout=5)
                    results.append(f"[WEB] GET {clean_path} -> HTTP {r.status_code} {r.text}")
                elif req.decoy == "api":
                    suffix = f"_{i}" if count > 1 else ""
                    r = requests.get(f"http://{API_DECOY_HOST}:8000{clean_path}{suffix}", timeout=5)
                    results.append(f"[API] GET {clean_path}{suffix} -> HTTP {r.status_code} {r.text}")
                elif req.decoy == "ssh":
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(4.0)
                    sock.connect((SSH_DECOY_HOST, 2222))
                    banner = sock.recv(128).decode(errors="ignore").strip()
                    sock.sendall(f"{req.path}\r\n".encode())
                    sock.close()
                    results.append(f"[SSH] :2222 -> {banner} | Payload: {req.path}")
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "detail": str(e), "log": results})

    return {"status": "ok", "events_fired": len(results), "log": results}


@app.get("/simulator/backend-status")
def get_backend_status():
    """Reads live counts & recent alerts from PostgreSQL so the UI reflects backend updates."""
    try:
        conn = psycopg2.connect(host=PG_HOST, port=PG_PORT, dbname=PG_DB, user=PG_USER, password=PG_PASS, connect_timeout=4)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT traffic_origin, source_type, layer_source, total_events, high_risk_events FROM v_synthetic_vs_decoy ORDER BY traffic_origin, total_events DESC;")
            breakdown = cur.fetchall()
            cur.execute("""
                SELECT alert_time::text, entity_key, threat_category, severity, source_type, description
                FROM speed_security_alerts
                WHERE entity_key ~ '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$'
                ORDER BY alert_time DESC
                LIMIT 8;
            """)
            decoy_alerts = cur.fetchall()
        conn.close()
        return {"ok": True, "breakdown": breakdown, "decoy_alerts": decoy_alerts}
    except Exception as e:
        return {"ok": False, "error": str(e), "breakdown": [], "decoy_alerts": []}


@app.get("/simulator", response_class=HTMLResponse)
async def attack_simulator_ui():
    return r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>HoneyTrap — Live Attack Simulator UI</title>
<style>
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }
  .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
  .header h1 { margin: 0; font-size: 22px; color: #38bdf8; }
  .btn-link { background: #10b981; color: #042f2e; padding: 10px 16px; border-radius: 8px; text-decoration: none; font-weight: 700; font-size: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; margin-bottom: 20px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px; }
  .card h3 { margin-top: 0; color: #f8fafc; font-size: 16px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; margin-left: 6px; }
  .b-web { background: #1d4ed8; color: #dbeafe; }
  .b-api { background: #7c3aed; color: #ede9fe; }
  .b-ssh { background: #b45309; color: #fef3c7; }
  button.atk { width: 100%; padding: 11px 14px; margin-top: 10px; border: none; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 13px; transition: 0.15s; }
  .atk-red { background: #ef4444; color: #fff; }
  .atk-red:hover { background: #dc2626; }
  .atk-amber { background: #f59e0b; color: #111827; }
  .atk-amber:hover { background: #d97706; }
  .atk-purple { background: #8b5cf6; color: #fff; }
  .atk-purple:hover { background: #7c3aed; }
  .custom-row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  select, input { background: #0f172a; color: #f8fafc; border: 1px solid #334155; padding: 10px; border-radius: 8px; font-size: 13px; }
  .log-box { background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; font-family: Consolas, monospace; font-size: 12px; color: #86efac; max-height: 180px; overflow-y: auto; white-space: pre-wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 10px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; }
  th { color: #94a3b8; font-weight: 600; }
  .sev-HIGH { color: #fbbf24; font-weight: 700; }
  .sev-CRITICAL { color: #f87171; font-weight: 700; }
  .sev-MEDIUM { color: #38bdf8; font-weight: 700; }
  .note { font-size: 12px; color: #94a3b8; margin-top: 8px; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>HoneyTrap — Live Decoy Attack Simulator & Backend Monitor</h1>
      <div class="note">Trigger real attacks against Web (:8080), API (:8000), and SSH (:2222) decoys & watch Kafka -> Speed Layer -> PostgreSQL update live.</div>
    </div>
    <a class="btn-link" href="http://localhost:8088/superset/dashboard/2/" target="_blank">Open Superset Dashboard ↗</a>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Web Decoy <span class="badge b-web">:8080</span></h3>
      <div class="note">Fires real HTTP requests at /login, /admin, and /database.</div>
      <button class="atk atk-amber" onclick="launch({target:'web_bruteforce'})">Launch Brute-Force (6x POST /login → AUTH_BURST)</button>
      <button class="atk atk-red" onclick="launch({target:'web_critical'})">Probe /admin & /database (Risk 9-10 → CRITICAL)</button>
    </div>

    <div class="card">
      <h3>API Decoy <span class="badge b-api">:8000</span></h3>
      <div class="note">Fires real REST probes at api-decoy:8000 endpoints.</div>
      <button class="atk atk-purple" onclick="launch({target:'api_scan'})">Scan 12 Endpoints (→ RESOURCE_ENUMERATION)</button>
      <button class="atk atk-red" onclick="launch({target:'api_secret'})">Probe /api/config & /api/secret/keys (→ CRITICAL)</button>
    </div>

    <div class="card">
      <h3>SSH Decoy <span class="badge b-ssh">:2222</span></h3>
      <div class="note">Opens real TCP connections to OpenSSH banner on ssh-decoy:2222.</div>
      <button class="atk atk-amber" onclick="launch({target:'ssh_bruteforce'})">SSH Brute-Force (6x Logins → AUTH_BURST)</button>
    </div>
  </div>

  <div class="card" style="margin-bottom: 20px;">
    <h3>Custom Manual Attack Input</h3>
    <div class="custom-row">
      <select id="cDecoy">
        <option value="web">Web Decoy (:8080)</option>
        <option value="api">API Decoy (:8000)</option>
        <option value="ssh">SSH Decoy (:2222)</option>
      </select>
      <input id="cPath" type="text" value="/admin/settings" placeholder="Path or SSH payload" style="flex:1; min-width:200px;" />
      <input id="cCount" type="number" value="5" min="1" max="25" style="width:70px;" title="Repeat count" />
      <button class="atk atk-red" style="width:auto; margin-top:0;" onclick="launchCustom()">Launch Custom Attack</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>Live Decoy Response Console</h3>
      <div id="atkLog" class="log-box">Ready. Click any attack button above to hit the live decoys...</div>
    </div>

    <div class="card">
      <h3>PostgreSQL Live Origin Breakdown (Auto-updates every 4s)</h3>
      <table>
        <thead><tr><th>Origin</th><th>Decoy</th><th>Layer</th><th>Events</th><th>High Risk</th></tr></thead>
        <tbody id="originBody"><tr><td colspan="5">Loading from PostgreSQL...</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h3>Latest Real-Time Live Decoy Alerts in PostgreSQL (<code>speed_security_alerts</code>)</h3>
    <div class="note">Speed Layer flushes new 1-minute windows to PostgreSQL every 10 seconds — watch your attacks appear here automatically!</div>
    <table>
      <thead><tr><th>Alert Time (UTC)</th><th>Attacker IP</th><th>Category</th><th>Severity</th><th>Decoy</th><th>Description</th></tr></thead>
      <tbody id="alertBody"><tr><td colspan="6">Loading alerts...</td></tr></tbody>
    </table>
  </div>

<script>
async function launch(payload) {
  const log = document.getElementById('atkLog');
  log.textContent = 'Sending live attack to decoy container...';
  try {
    const r = await fetch('/simulator/attack', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    const d = await r.json();
    log.textContent = `Fired ${d.events_fired || 0} live decoy event(s) -> Kafka -> Speed Layer!\n\n` + (d.log || []).join('\n');
    setTimeout(refreshBackend, 1500);
  } catch (e) {
    log.textContent = 'Error: ' + e;
  }
}

function launchCustom() {
  launch({
    target: 'custom',
    decoy: document.getElementById('cDecoy').value,
    path: document.getElementById('cPath').value,
    count: parseInt(document.getElementById('cCount').value || '1', 10)
  });
}

async function refreshBackend() {
  try {
    const r = await fetch('/simulator/backend-status');
    const d = await r.json();
    if (!d.ok) return;

    const ob = document.getElementById('originBody');
    ob.innerHTML = d.breakdown.map(row =>
      `<tr><td><b>${row.traffic_origin}</b></td><td>${row.source_type}</td><td>${row.layer_source}</td><td>${row.total_events}</td><td>${row.high_risk_events}</td></tr>`
    ).join('');

    const ab = document.getElementById('alertBody');
    if (d.decoy_alerts.length === 0) {
      ab.innerHTML = '<tr><td colspan="6">No live decoy alerts yet — click an attack button above and wait ~10s!</td></tr>';
    } else {
      ab.innerHTML = d.decoy_alerts.map(a =>
        `<tr><td>${a.alert_time.slice(0,19)}</td><td>${a.entity_key}</td><td>${a.threat_category}</td><td class="sev-${a.severity}">${a.severity}</td><td>${a.source_type}</td><td>${a.description}</td></tr>`
      ).join('');
    }
  } catch (e) {}
}

refreshBackend();
setInterval(refreshBackend, 4000);
</script>
</body>
</html>"""


if __name__ == "__main__":
    print(f"[Web Decoy] Starting on port {WEB_PORT}...")
    uvicorn.run(app, host="0.0.0.0", port=WEB_PORT)
