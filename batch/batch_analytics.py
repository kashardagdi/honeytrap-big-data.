import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Tuple

# =========================================================================
# HONEYTRAP - BATCH ANALYTICS ENGINE
# =========================================================================

def deduplicate_events(raw_events: List[dict]) -> List[dict]:
    """
    Deduplicates records by unique event_id, keeping the latest ingest_time.
    Guarantees master dataset cleanliness before batch aggregation.
    """
    seen = {}
    for event in raw_events:
        eid = event.get("event_id")
        if not eid:
            continue
        if eid not in seen:
            seen[eid] = event
        else:
            # Keep record with newest ingest_time
            if event.get("ingest_time", "") > seen[eid].get("ingest_time", ""):
                seen[eid] = event
    return list(seen.values())


def compute_batch_aggregates(
    events: List[dict],
    batch_job_id: str,
    window_start: datetime,
    window_end: datetime
) -> List[tuple]:
    """
    Computes authoritative aggregated metrics for the batch time window.
    Groups by (entity_key, source_type).
    """
    grouped = defaultdict(list)
    for e in events:
        entity = e.get("entity_key", "unknown")
        source = e.get("source_type", "unknown")
        grouped[(entity, source)].append(e)

    results = []
    for (entity, source), ev_list in grouped.items():
        total_events = len(ev_list)
        failed_auth = sum(1 for e in ev_list if e.get("outcome") == "failure" and "login" in str(e.get("action", "")))
        high_risk = sum(1 for e in ev_list if e.get("risk_weight", 0) >= 7)
        avg_risk = round(sum(e.get("risk_weight", 0) for e in ev_list) / float(total_events), 2)
        distinct_resources = len(set(e.get("resource_id", "") for e in ev_list))

        # Detect attack pattern
        attacks = set()
        if failed_auth >= 5:
            attacks.add("auth_burst")
        if distinct_resources >= 10:
            attacks.add("resource_enumeration")
        if any(e.get("risk_weight", 0) >= 9 for e in ev_list):
            attacks.add("critical_anomaly")
        if not attacks:
            attacks.add("normal")

        attacks_str = ",".join(sorted(list(attacks)))

        results.append((
            window_start,
            window_end,
            entity,
            source,
            total_events,
            failed_auth,
            high_risk,
            avg_risk,
            distinct_resources,
            attacks_str,
            batch_job_id
        ))

    return results
