
import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime

FILE = Path("data/raw/honeypot_events.jsonl")

events = []

with FILE.open("r", encoding="utf-8") as f:
    for line in f:
        events.append(json.loads(line))


def event_time(event):
    return datetime.fromisoformat(event["event_time"])


# Group events by scenario and entity
groups = defaultdict(list)

for event in events:
    key = (event["test_run_id"], event["entity_key"])
    groups[key].append(event)


print("\n===== HONEYTRAP SCENARIO VALIDATION =====")


# 1. Authentication burst validation

auth_valid = 0

for (scenario, entity), records in groups.items():

    if scenario != "auth_burst":
        continue

    failures = [
        e for e in records
        if e["event_type"] == "authentication"
        and e["outcome"] == "failure"
    ]

    times = sorted(event_time(e) for e in failures)

    # Sliding-window check: 10 failures within 2 minutes
    for i in range(len(times) - 9):
        if (times[i + 9] - times[i]).total_seconds() <= 120:
            auth_valid += 1
            break

print("\nAUTHENTICATION BURST")
print("Valid entities:", auth_valid)
print("Expected:", 100)


# 2. Resource enumeration validation

enum_valid = 0

for (scenario, entity), records in groups.items():

    if scenario != "resource_enumeration":
        continue

    records = sorted(records, key=event_time)

    # Sliding-window check: 20 distinct resources within 5 minutes
    for i in range(len(records)):
        window = [
            e for e in records[i:]
            if (event_time(e) - event_time(records[i])).total_seconds() <= 300
        ]

        resources = {
            e["resource_id"] for e in window
        }

        if len(resources) >= 20:
            enum_valid += 1
            break

print("\nRESOURCE ENUMERATION")
print("Valid entities:", enum_valid)
print("Expected:", 100)


# 3. Cross-decoy traversal validation

cross_valid = 0

for (scenario, entity), records in groups.items():

    if scenario != "cross_decoy":
        continue

    records = sorted(records, key=event_time)

    # Sliding-window check: SSH + Web + API within 5 minutes
    for i in range(len(records)):
        window = [
            e for e in records[i:]
            if (event_time(e) - event_time(records[i])).total_seconds() <= 300
        ]

        sources = {
            e["source_type"] for e in window
        }

        if {"ssh", "web", "api"}.issubset(sources):
            cross_valid += 1
            break

print("\nCROSS-DECOY TRAVERSAL")
print("Valid entities:", cross_valid)
print("Expected:", 1000)


# 4. Final validation

print("\n===== FINAL RESULTS =====")

checks = [
    ("Authentication burst", auth_valid, 100),
    ("Resource enumeration", enum_valid, 100),
    ("Cross-decoy traversal", cross_valid, 1000)
]

all_passed = True

for name, actual, expected in checks:

    passed = actual == expected

    print(
        f"{name}: {'PASS' if passed else 'FAIL'} "
        f"({actual}/{expected})"
    )

    if not passed:
        all_passed = False

print("\nOverall:", "PASS" if all_passed else "FAIL")
