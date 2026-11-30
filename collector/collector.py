import os
import uuid
from datetime import datetime, timezone
import psutil

from shared.constants import HealthState, Severity, EventType
from shared.schemas import OutboundTelemetryEvent, filter_to_allow_list
from collector.privacy import enforce_privacy_policy

def collect_raw_metrics() -> dict:
    """Collects system metrics and raw local host metadata."""
    root_path = "C:\\" if os.name == "nt" else "/"
    net_io = psutil.net_io_counters()

    # Raw local dictionary includes sensitive details that must remain local
    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage(root_path).percent,
        "net_bytes_sent": float(net_io.bytes_sent),
        "net_bytes_recv": float(net_io.bytes_recv),
        # Sensitive local information that MUST NOT leave the environment
        "raw_hostname": os.environ.get("COMPUTERNAME", "localhost"),
        "raw_interfaces": list(psutil.net_if_addrs().keys()),
    }

def derive_health_state(cpu: float, mem: float, disk: float) -> tuple[HealthState, Severity]:
    max_util = max(cpu, mem, disk)
    if max_util >= 90.0:
        return HealthState.POOR, Severity.CRITICAL
    elif max_util >= 75.0:
        return HealthState.FAIR, Severity.WARNING
    elif max_util >= 50.0:
        return HealthState.GOOD, Severity.INFORMATIONAL
    return HealthState.EXCELLENT, Severity.INFORMATIONAL

def derive_single_metric_health(metric_name: str, value: float) -> tuple[HealthState, Severity]:
    """Derives individual health state and severity matching the specific metric value."""
    is_percent = "percent" in metric_name or "usage" in metric_name
    if not is_percent:
        return HealthState.GOOD, Severity.INFORMATIONAL
    if value >= 90.0:
        return HealthState.POOR, Severity.CRITICAL
    elif value >= 75.0:
        return HealthState.FAIR, Severity.WARNING
    elif value >= 50.0:
        return HealthState.GOOD, Severity.INFORMATIONAL
    return HealthState.EXCELLENT, Severity.INFORMATIONAL

def create_outbound_events(
    raw_data: dict,
    tenant_id: str = "tenant-001",
    collector_id: str = "col-001",
    source_id: str = "src-host",
) -> list[OutboundTelemetryEvent]:
    """Applies allow-list filtering, redacts sensitive host data, and returns schema-compliant events."""
    now = datetime.now(timezone.utc)

    metrics = [
        ("cpu_usage_percent", float(raw_data["cpu_percent"]), f"CPU utilization at {raw_data['cpu_percent']}%"),
        ("memory_usage_percent", float(raw_data["memory_percent"]), f"Memory utilization at {raw_data['memory_percent']}%"),
        ("disk_usage_percent", float(raw_data["disk_percent"]), f"Disk utilization at {raw_data['disk_percent']}%"),
        ("network_bytes_sent", float(raw_data["net_bytes_sent"]), "Outbound network bytes counter"),
        ("network_bytes_recv", float(raw_data["net_bytes_recv"]), "Inbound network bytes counter"),
    ]

    events = []
    for metric_name, value, summary in metrics:
        metric_health, metric_sev = derive_single_metric_health(metric_name, value)
        candidate_record = {
            "event_id": f"evt-{uuid.uuid4().hex[:12]}",
            "tenant_id": tenant_id,
            "collector_id": collector_id,
            "source_id": source_id,
            "event_timestamp": now,
            "event_type": EventType.METRIC,
            "severity": metric_sev,
            "metric_name": metric_name,
            "metric_value": value,
            "health_state": metric_health,
            "alert_summary": summary,
            # Pass raw details here to prove they get stripped by allow-list filter
            "raw_hostname": raw_data.get("raw_hostname"),
            "raw_interfaces": raw_data.get("raw_interfaces"),
        }

        # Enforce full privacy pipeline: secret scrubbing, pseudonymization, allow-listing, and audit
        event, _ = enforce_privacy_policy(candidate_record)
        events.append(event)

    return events
