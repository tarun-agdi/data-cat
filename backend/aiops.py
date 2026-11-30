import math
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from shared.schemas import OutboundTelemetryEvent
from backend.database import (
    get_recent_metric_history,
    find_correlating_incident,
    normalize_to_utc,
    save_or_update_incident,
)

MIN_BASELINE_SAMPLES = 5
SIGMA_THRESHOLD = 2.5
CORRELATION_WINDOW_SECONDS = 300  # 5 minutes

def detect_anomaly(current_value: float, history: list[float]) -> tuple[bool, dict[str, Any] | None]:
    """Detects statistical anomalies (spikes and drops) using rolling mean and standard deviation."""
    if len(history) < MIN_BASELINE_SAMPLES:
        # Avoid false alerts when history is insufficient
        return False, None

    mean = sum(history) / len(history)
    variance = sum((x - mean) ** 2 for x in history) / (len(history) - 1)
    std = math.sqrt(variance)

    if std < 0.001:
        # Flat baseline: flag only if substantial jump or drop
        if abs(current_value - mean) >= 15.0:
            z_score = (current_value - mean) / 1.0
            is_anomaly = True
        else:
            return False, None
    else:
        z_score = (current_value - mean) / std
        is_anomaly = abs(z_score) >= SIGMA_THRESHOLD

    if not is_anomaly:
        return False, None

    direction = "spike" if (current_value > mean) else "drop"

    return True, {
        "observed_value": round(current_value, 2),
        "baseline_mean": round(mean, 2),
        "baseline_std": round(std, 2),
        "z_score": round(z_score, 2),
        "direction": direction,
        "deviation_reason": (
            f"Observed value ({round(current_value, 1)}) {direction} deviated {round(abs(z_score), 1)} "
            f"standard deviations from baseline mean of {round(mean, 1)}"
        ),
    }

def generate_recommendation(metric_name: str, anomaly_info: dict[str, Any]) -> dict[str, Any]:
    """Produces explainable recommendation with direction-aware hypothesis and suggested action."""
    direction = anomaly_info.get("direction", "spike")

    hypotheses = {
        "spike": {
            "cpu_usage_percent": "Hypothesis: Elevated CPU load may indicate heavy background jobs, unoptimized queries, or process contention.",
            "memory_usage_percent": "Hypothesis: Abnormal memory elevation suggests buffer bloat, unreleased cache, or potential leak.",
            "disk_usage_percent": "Hypothesis: Unexpected disk space growth indicates rapid log generation or temp file accumulation.",
            "network_bytes_sent": "Hypothesis: Network throughput spike may indicate bulk egress or data replication.",
            "network_bytes_recv": "Hypothesis: High ingress burst suggests external traffic surge or large payload transfers.",
        },
        "drop": {
            "cpu_usage_percent": "Hypothesis: Sudden drop in CPU activity may indicate process crash, deadlocked threads, stalled worker queues, or service termination.",
            "memory_usage_percent": "Hypothesis: Sharp memory reduction suggests unexpected process crash, restart, or worker eviction by OOM killer.",
            "disk_usage_percent": "Hypothesis: Significant disk usage drop indicates partition unmount or bulk data purge.",
            "network_bytes_sent": "Hypothesis: Sudden cessation of outbound traffic indicates network interface disconnect, firewall block, or gateway failure.",
            "network_bytes_recv": "Hypothesis: Sudden cessation of inbound traffic indicates upstream service outage, route failure, or port block.",
        },
    }

    actions = {
        "spike": {
            "cpu_usage_percent": "Inspect host process table, identify top CPU consumers, and check database slow-query logs.",
            "memory_usage_percent": "Inspect application memory allocations, verify garbage collection rate, and review cache size limits.",
            "disk_usage_percent": "Check directory disk allocation, verify log rotation rules, and clean ephemeral caches.",
            "network_bytes_sent": "Review active socket connections and check outbound transfer destinations.",
            "network_bytes_recv": "Verify incoming traffic rates and inspect API gateway request patterns.",
        },
        "drop": {
            "cpu_usage_percent": "Check host process status, inspect daemon health, and review application crash logs or termination signals.",
            "memory_usage_percent": "Inspect kernel dmesg for OOM killer invocations, verify service restart counts, and check crash dumps.",
            "disk_usage_percent": "Verify filesystem mount points and confirm whether planned data truncation or cleanup occurred.",
            "network_bytes_sent": "Inspect local network interface status, gateway routing, and firewall rules.",
            "network_bytes_recv": "Verify upstream gateway health and inspect DNS / ingress route availability.",
        },
    }

    direction_hypotheses = hypotheses.get(direction, hypotheses["spike"])
    direction_actions = actions.get(direction, actions["spike"])

    default_hypothesis = (
        f"Hypothesis: Operating metric surged significantly above normal baseline."
        if direction == "spike"
        else f"Hypothesis: Operating metric plummeted significantly below normal baseline."
    )
    default_action = "Review service logs and monitor system health around this event timestamp."

    return {
        "affected_metric": metric_name,
        "observed_value": anomaly_info["observed_value"],
        "baseline_value": anomaly_info["baseline_mean"],
        "reason": anomaly_info["deviation_reason"],
        "hypothesis": direction_hypotheses.get(metric_name, default_hypothesis),
        "suggested_action": direction_actions.get(metric_name, default_action),
    }

def process_telemetry_event(
    event: OutboundTelemetryEvent,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Analyzes ingested event against recent baseline and correlates using event timestamps."""
    history = get_recent_metric_history(
        tenant_id=event.tenant_id,
        metric_name=event.metric_name,
        exclude_event_id=event.event_id,
        db_path=db_path,
    )

    is_anomaly, anomaly_info = detect_anomaly(event.metric_value, history)
    if not is_anomaly or not anomaly_info:
        return None

    recommendation = generate_recommendation(event.metric_name, anomaly_info)

    # Normalize event timestamp to timezone-aware UTC datetime
    event_dt = normalize_to_utc(event.event_timestamp)
    timestamp_str = event_dt.isoformat()

    # Correlation: Find existing incident for this tenant within event-time window
    active_inc = find_correlating_incident(
        tenant_id=event.tenant_id,
        event_dt=event_dt,
        window_seconds=CORRELATION_WINDOW_SECONDS,
        db_path=db_path,
    )

    if active_inc:
        incident_id = active_inc["incident_id"]
        details = active_inc.get("details", {})
        anomalies = details.get("anomalies", [])
        recommendations = details.get("recommendations", [])

        anomalies.append({
            "event_id": event.event_id,
            "metric_name": event.metric_name,
            "anomaly_info": anomaly_info,
            "timestamp": timestamp_str,
            "source_id": event.source_id,
            "collector_id": event.collector_id,
        })
        recommendations.append(recommendation)

        # Evaluate service topology for likely upstream contributors
        from backend.database import get_topology_for_tenant
        topology = get_topology_for_tenant(event.tenant_id, db_path=db_path)
        analysis = topology.analyze_incident_anomalies(anomalies)
        if analysis:
            details["topology_analysis"] = analysis
            if analysis.get("likely_upstream_cause"):
                details["likely_cause"] = analysis["likely_upstream_cause"]

        # Update event-time boundaries
        existing_started = normalize_to_utc(active_inc["started_at"])
        existing_last_seen = normalize_to_utc(active_inc["last_seen_at"])

        new_started = min(existing_started, event_dt).isoformat()
        new_last_seen = max(existing_last_seen, event_dt).isoformat()

        # Escalate severity to critical if either event was critical
        new_severity = "critical" if (active_inc["severity"] == "critical" or event.severity == "critical") else "warning"

        updated_incident = {
            "incident_id": incident_id,
            "tenant_id": event.tenant_id,
            "severity": new_severity,
            "title": f"Correlated Incident ({len(anomalies)} anomalies detected)",
            "started_at": new_started,
            "last_seen_at": new_last_seen,
            "details": details,
        }
        save_or_update_incident(updated_incident, db_path=db_path)
        return updated_incident
    else:
        # Create new correlated incident starting at event timestamp
        new_incident_id = f"inc-{uuid.uuid4().hex[:10]}"
        anom_item = {
            "event_id": event.event_id,
            "metric_name": event.metric_name,
            "anomaly_info": anomaly_info,
            "timestamp": timestamp_str,
            "source_id": event.source_id,
            "collector_id": event.collector_id,
        }
        details_obj = {
            "anomalies": [anom_item],
            "recommendations": [recommendation],
        }

        # Evaluate service topology for initial anomaly
        from backend.database import get_topology_for_tenant
        topology = get_topology_for_tenant(event.tenant_id, db_path=db_path)
        analysis = topology.analyze_incident_anomalies([anom_item])
        if analysis:
            details_obj["topology_analysis"] = analysis
            if analysis.get("likely_upstream_cause"):
                details_obj["likely_cause"] = analysis["likely_upstream_cause"]

        new_incident = {
            "incident_id": new_incident_id,
            "tenant_id": event.tenant_id,
            "severity": "critical" if event.severity == "critical" else "warning",
            "title": f"Anomaly Detected: {event.metric_name}",
            "started_at": timestamp_str,
            "last_seen_at": timestamp_str,
            "details": details_obj,
        }
        save_or_update_incident(new_incident, db_path=db_path)
        return new_incident
