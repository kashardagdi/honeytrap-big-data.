
import json
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

FILE = Path("data/raw/honeypot_events.jsonl")

events = []

# Read dataset
with FILE.open("r", encoding="utf-8") as f:
    for line in f:
        events.append(json.loads(line))

print("\n========== HONEYTRAP DATASET REPORT ==========")

# 1. Total events
print("\nTotal events:", len(events))

# 2. Event ID uniqueness
ids = [e["event_id"] for e in events]

print("Unique event IDs:", len(set(ids)))
print("Duplicate IDs:", len(ids) - len(set(ids)))

# 3. Complete record uniqueness
records = [json.dumps(e, sort_keys=True) for e in events]

print("Unique complete records:", len(set(records)))
print("Duplicate records:", len(records) - len(set(records)))

# 4. Events by decoy
print("\n--- EVENTS BY SOURCE ---")

source_counts = Counter(e["source_type"] for e in events)

for source, count in sorted(source_counts.items()):
    print(f"{source}: {count}")

# 5. Events by scenario
print("\n--- EVENTS BY SCENARIO ---")

scenario_counts = Counter(e["test_run_id"] for e in events)

for scenario, count in sorted(scenario_counts.items()):
    print(f"{scenario}: {count}")

# 6. Events by outcome
print("\n--- EVENTS BY OUTCOME ---")

outcome_counts = Counter(e["outcome"] for e in events)

for outcome, count in sorted(outcome_counts.items()):
    print(f"{outcome}: {count}")

# 7. Most frequently accessed resources
print("\n--- TOP 10 RESOURCES ---")

resource_counts = Counter(e["resource_id"] for e in events)

for resource, count in resource_counts.most_common(10):
    print(f"{resource}: {count}")

# 8. Entity correlation
print("\n--- CROSS-DECOY ENTITIES ---")

entity_sources = defaultdict(set)

for event in events:
    entity_sources[event["entity_key"]].add(
        event["source_type"]
    )

cross_entities = {
    entity: sources
    for entity, sources in entity_sources.items()
    if len(sources) >= 2
}

print("Entities appearing in multiple decoys:",
      len(cross_entities))

# 9. Timestamp validation
print("\n--- TIMESTAMP VALIDATION ---")

valid_timestamps = True

for event in events:
    try:
        datetime.fromisoformat(event["event_time"])
        datetime.fromisoformat(event["ingest_time"])
    except (ValueError, TypeError):
        valid_timestamps = False
        break

print("All timestamps valid:", valid_timestamps)

# 10. Risk distribution
print("\n--- RISK WEIGHT DISTRIBUTION ---")

risk_counts = Counter(e["risk_weight"] for e in events)

for risk, count in sorted(risk_counts.items()):
    print(f"Risk {risk}: {count}")

print("\n========== INSPECTION COMPLETED ==========")
