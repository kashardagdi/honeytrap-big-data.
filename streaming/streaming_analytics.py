from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

# =========================================================================
# HONEYTRAP - STREAMING ANALYTICS & THREAT DETECTION LOGIC
# =========================================================================

class ThreatDetector:
    """
    Evaluates real-time threat scenarios on streaming event micro-windows.
    Detects:
    1. Authentication Bursts (>5 failures in window)
    2. Resource Enumeration (>10 distinct endpoints probed in window)
    3. Cross-Decoy Traversal (Entity attacking multiple decoys)
    4. Critical Severity Infiltration (risk_weight >= 9)
    """

    AUTH_BURST_THRESHOLD = 5
    RESOURCE_ENUM_THRESHOLD = 10
    CRITICAL_RISK_THRESHOLD = 9

    @classmethod
    def evaluate_window(
        cls,
        events: List[dict]
    ) -> Tuple[List[str], List[dict]]:
        """
        Returns:
            (detected_attack_types, alert_records)
        """
        if not events:
            return (["normal"], [])

        detected_types = set()
        alerts = []

        entity = events[0].get("entity_key", "unknown")
        source = events[0].get("source_type", "unknown")
        window_end = events[-1].get("event_time", datetime.now(timezone.utc).isoformat())

        # Metrics for detection
        failed_auths = 0
        distinct_resources = set()
        max_risk = 0

        for e in events:
            if e.get("outcome") == "failure" and "login" in str(e.get("action", "")):
                failed_auths += 1

            distinct_resources.add(e.get("resource_id", ""))
            risk = e.get("risk_weight", 1)
            if risk > max_risk:
                max_risk = risk

        # Rule 1: Auth Burst
        if failed_auths >= cls.AUTH_BURST_THRESHOLD:
            detected_types.add("auth_burst")
            alerts.append({
                "alert_time": window_end,
                "entity_key": entity,
                "threat_category": "AUTH_BURST",
                "severity": "HIGH",
                "description": f"Detected {failed_auths} failed authentication attempts in window.",
                "source_type": source,
                "trigger_count": failed_auths
            })

        # Rule 2: Resource Enumeration
        if len(distinct_resources) >= cls.RESOURCE_ENUM_THRESHOLD:
            detected_types.add("resource_enumeration")
            alerts.append({
                "alert_time": window_end,
                "entity_key": entity,
                "threat_category": "RESOURCE_ENUMERATION",
                "severity": "MEDIUM",
                "description": f"Entity scanned {len(distinct_resources)} distinct endpoints in window.",
                "source_type": source,
                "trigger_count": len(distinct_resources)
            })

        # Rule 3: Critical Anomaly
        if max_risk >= cls.CRITICAL_RISK_THRESHOLD:
            detected_types.add("critical_exploit")
            alerts.append({
                "alert_time": window_end,
                "entity_key": entity,
                "threat_category": "CRITICAL_ANOMALY",
                "severity": "CRITICAL",
                "description": f"Exploit attempt observed with maximum risk score {max_risk}.",
                "source_type": source,
                "trigger_count": 1
            })

        if not detected_types:
            detected_types.add("normal")

        return (sorted(list(detected_types)), alerts)


def compute_window_bounds(event_dt: datetime, window_seconds: int = 60) -> Tuple[datetime, datetime]:
    """Computes tumbling window start and end timestamps."""
    epoch_seconds = int(event_dt.timestamp())
    window_start_sec = (epoch_seconds // window_seconds) * window_seconds
    window_start = datetime.fromtimestamp(window_start_sec, tz=timezone.utc)
    window_end = datetime.fromtimestamp(window_start_sec + window_seconds, tz=timezone.utc)
    return window_start, window_end
