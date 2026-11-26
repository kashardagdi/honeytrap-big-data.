import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from faker import Faker

# -----------------------------------------
# HONEYTRAP - SYNTHETIC EVENT GENERATOR
# Version: 2.0 (Lambda & Kappa Ready)
# -----------------------------------------

fake = Faker()

random.seed(42)
Faker.seed(42)

OUTPUT_DIR = Path("data/raw")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

TOTAL_EVENTS = 10000

BASE_TIME = datetime.now(timezone.utc)

SSH_ACTIONS = [
    "login_attempt",
    "command_execution",
    "session_open",
    "file_access",
    "shell_interaction"
]

WEB_ACTIONS = [
    "login_attempt",
    "admin_page_access",
    "page_view",
    "form_submission",
    "directory_access"
]

API_ACTIONS = [
    "resource_access",
    "api_request",
    "endpoint_scan",
    "unauthorized_request",
    "data_query"
]

RESOURCES = [
    "/admin",
    "/admin/users",
    "/admin/settings",
    "/login",
    "/dashboard",
    "/api/users",
    "/api/products",
    "/api/orders",
    "/api/config",
    "/api/settings",
    "/backup",
    "/robots.txt",
    "/server-status",
    "/database",
    "/uploads"
]


# -----------------------------------------
# EVENT CREATION (Common Data Contract)
# -----------------------------------------

def create_event(
    source,
    entity,
    scenario,
    event_time,
    action,
    event_type,
    outcome,
    resource,
    risk=None,
    bytes_transferred=None,
    response_time_ms=None
):
    if risk is None:
        risk = random.randint(1, 10)
    if bytes_transferred is None:
        bytes_transferred = random.randint(128, 65536)
    if response_time_ms is None:
        response_time_ms = round(random.uniform(5.0, 850.0), 2)

    return {
        "event_id": str(uuid.uuid4()),
        "event_time": event_time.isoformat(),
        "ingest_time": datetime.now(timezone.utc).isoformat(),
        "source_type": source,
        "decoy_id": f"{source}_01",
        "entity_key": entity,
        "session_id": f"session_{uuid.uuid4().hex[:12]}",
        "event_type": event_type,
        "action": action,
        "outcome": outcome,
        "resource_id": resource,
        "risk_weight": risk,
        "bytes_transferred": bytes_transferred,
        "response_time_ms": response_time_ms,
        "schema_version": "1.0",
        "test_run_id": scenario
    }


def random_time(start, end):
    seconds = random.randint(
        0,
        max(0, int((end - start).total_seconds()))
    )
    return start + timedelta(seconds=seconds)


# -----------------------------------------
# SCENARIO 1: NORMAL ACTIVITY
# -----------------------------------------

def generate_normal_activity(events):
    for _ in range(2000):
        source = random.choice(["ssh", "web", "api"])
        if source == "ssh":
            action = random.choice(SSH_ACTIONS)
        elif source == "web":
            action = random.choice(WEB_ACTIONS)
        else:
            action = random.choice(API_ACTIONS)

        entity = f"normal_{uuid.uuid4().hex[:10]}"

        events.append(create_event(
            source,
            entity,
            "normal_activity",
            random_time(BASE_TIME - timedelta(hours=24), BASE_TIME),
            action,
            "normal_interaction",
            "success",
            random.choice(RESOURCES)
        ))


# -----------------------------------------
# SCENARIO 2: AUTHENTICATION BURST
# 100 entities x 10 failed attempts
# -----------------------------------------

def generate_auth_burst(events):
    for entity_number in range(100):
        entity = f"auth_attacker_{entity_number:03d}"
        start = BASE_TIME - timedelta(hours=2)
        for _ in range(10):
            events.append(create_event(
                "ssh",
                entity,
                "auth_burst",
                random_time(start, start + timedelta(minutes=2)),
                "login_attempt",
                "authentication",
                "failure",
                "/login",
                risk=8
            ))


# -----------------------------------------
# SCENARIO 3: RESOURCE ENUMERATION
# 100 entities x 20 distinct resources
# -----------------------------------------

def generate_resource_enumeration(events):
    for entity_number in range(100):
        entity = f"enum_attacker_{entity_number:03d}"
        start = BASE_TIME - timedelta(hours=1)
        resources = [
            f"/api/resource/{entity_number}/{i}"
            for i in range(20)
        ]
        for resource in resources:
            events.append(create_event(
                "api",
                entity,
                "resource_enumeration",
                random_time(start, start + timedelta(minutes=5)),
                "resource_access",
                "api_access",
                "success",
                resource,
                risk=6
            ))


# -----------------------------------------
# SCENARIO 4: CROSS-DECOY TRAVERSAL
# 1000 entities x 3 decoys
# -----------------------------------------

def generate_cross_decoy(events):
    for entity_number in range(1000):
        entity = f"cross_attacker_{entity_number:04d}"
        start = BASE_TIME - timedelta(minutes=30)
        interactions = [
            ("ssh", "login_attempt", "authentication", "failure", "/login"),
            ("web", "admin_page_access", "web_access", "success", "/admin"),
            ("api", "resource_access", "api_access", "success", "/api/config")
        ]
        for source, action, event_type, outcome, resource in interactions:
            events.append(create_event(
                source,
                entity,
                "cross_decoy",
                random_time(start, start + timedelta(minutes=5)),
                action,
                event_type,
                outcome,
                resource,
                risk=9
            ))


# -----------------------------------------
# SCENARIO 5: RANDOM SUSPICIOUS ACTIVITY
# -----------------------------------------

def generate_suspicious_activity(events):
    suspicious_actions = [
        "unauthorized_access",
        "directory_traversal",
        "endpoint_scan",
        "suspicious_login",
        "sensitive_resource_access"
    ]
    for _ in range(2000):
        source = random.choice(["ssh", "web", "api"])
        entity = f"suspicious_{uuid.uuid4().hex[:10]}"
        action = random.choice(suspicious_actions)

        events.append(create_event(
            source,
            entity,
            "random_suspicious",
            random_time(BASE_TIME - timedelta(hours=12), BASE_TIME),
            action,
            "suspicious_activity",
            random.choice(["failure", "success"]),
            random.choice(RESOURCES),
            risk=random.randint(6, 10)
        ))


# -----------------------------------------
# LIVE STREAM GENERATOR CLASS
# -----------------------------------------

class LiveStreamGenerator:
    """
    Generates continuous live events simulating realistic attacks
    with on-demand injection of duplicates and late/out-of-order events.
    """
    def __init__(self, duplicate_rate=0.0, late_rate=0.0, late_seconds=300):
        self.duplicate_rate = duplicate_rate
        self.late_rate = late_rate
        self.late_seconds = late_seconds
        self.recent_events = []
        self.attacker_pool = [f"attacker_{i:03d}" for i in range(50)]

    def next_event(self):
        now = datetime.now(timezone.utc)

        # 1. On-demand duplicate injection
        if self.recent_events and random.random() < self.duplicate_rate:
            dup = dict(random.choice(self.recent_events))
            # Same event_id and event_time, newer ingest_time (replay test)
            dup["ingest_time"] = now.isoformat()
            return dup

        # 2. On-demand late / out-of-order event injection
        event_time = now
        is_late = False
        if random.random() < self.late_rate:
            lag = random.randint(int(self.late_seconds * 0.5), int(self.late_seconds * 1.5))
            event_time = now - timedelta(seconds=lag)
            is_late = True

        # 3. Pick scenario
        scenario_weight = random.random()
        if scenario_weight < 0.60:
            # Normal traffic
            source = random.choice(["ssh", "web", "api"])
            action = random.choice(SSH_ACTIONS if source == "ssh" else (WEB_ACTIONS if source == "web" else API_ACTIONS))
            entity = f"user_{random.randint(100, 999)}"
            event = create_event(
                source=source,
                entity=entity,
                scenario="normal_live" if not is_late else "late_normal",
                event_time=event_time,
                action=action,
                event_type="interaction",
                outcome="success",
                resource=random.choice(RESOURCES),
                risk=random.randint(1, 4)
            )
        elif scenario_weight < 0.80:
            # Auth burst / brute-force
            entity = random.choice(self.attacker_pool)
            event = create_event(
                source="ssh",
                entity=entity,
                scenario="auth_burst_live",
                event_time=event_time,
                action="login_attempt",
                event_type="authentication",
                outcome="failure",
                resource="/login",
                risk=8
            )
        elif scenario_weight < 0.92:
            # Resource enumeration / scanning
            entity = random.choice(self.attacker_pool)
            event = create_event(
                source="api",
                entity=entity,
                scenario="enumeration_live",
                event_time=event_time,
                action="resource_access",
                event_type="api_access",
                outcome=random.choice(["success", "failure"]),
                resource=f"/api/v1/scan_{random.randint(1, 100)}",
                risk=7
            )
        else:
            # Cross decoy attack
            entity = random.choice(self.attacker_pool)
            source = random.choice(["ssh", "web", "api"])
            event = create_event(
                source=source,
                entity=entity,
                scenario="cross_decoy_live",
                event_time=event_time,
                action="unauthorized_access",
                event_type="breach_attempt",
                outcome="failure",
                resource=random.choice(RESOURCES),
                risk=10
            )

        # Maintain buffer of last 500 events for duplicate generation
        self.recent_events.append(event)
        if len(self.recent_events) > 500:
            self.recent_events.pop(0)

        return event


# -----------------------------------------
# DATASET VALIDATION
# -----------------------------------------

def validate_dataset(events):
    event_ids = [event["event_id"] for event in events]
    serialized = [
        json.dumps(event, sort_keys=True)
        for event in events
    ]

    assert len(event_ids) == len(set(event_ids)), "Duplicate event IDs detected!"
    assert len(serialized) == len(set(serialized)), "Duplicate complete records detected!"
    assert len(events) == TOTAL_EVENTS, "Unexpected event count!"

    print("\nDATASET VALIDATION")
    print("-------------------------")
    print("Total events:", len(events))
    print("Unique IDs:", len(set(event_ids)))
    print("Unique records:", len(set(serialized)))
    print("Duplicate IDs: 0")
    print("Duplicate records: 0")
    print("Validation successful!")


# -----------------------------------------
# SAVE DATASET
# -----------------------------------------

def save_dataset(events):
    output_file = OUTPUT_DIR / "honeypot_events.jsonl"
    with output_file.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event) + "\n")

    print("\nDATASET SAVED")
    print("-------------------------")
    print("File:", output_file)
    print("Format: JSON Lines")


# -----------------------------------------
# MAIN
# -----------------------------------------

def generate_dataset():
    events = []
    print("Generating HoneyTrap dataset...")
    generate_normal_activity(events)
    generate_auth_burst(events)
    generate_resource_enumeration(events)
    generate_cross_decoy(events)
    generate_suspicious_activity(events)

    random.shuffle(events)
    validate_dataset(events)
    save_dataset(events)


if __name__ == "__main__":
    generate_dataset()
