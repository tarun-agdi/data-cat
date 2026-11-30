"""
DATA CAT — Universal Telemetry Stream Adapter
Parses, normalizes, and validates telemetry from structured JSON / NDJSON streams,
files, and payload dictionaries into allow-listed OutboundTelemetryEvents.
"""
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any, Iterable
import uuid

from shared.constants import HealthState, Severity, EventType
from shared.schemas import OutboundTelemetryEvent, filter_to_allow_list
from collector.privacy import enforce_privacy_policy
from collector.outbox import queue_outbound_event

logger = logging.getLogger("stream-adapter")


def normalize_timestamp(val: Any) -> datetime:
    """Normalizes an incoming timestamp (epoch int/float, ISO string, or datetime) to UTC datetime."""
    if val is None:
        return datetime.now(timezone.utc)

    if isinstance(val, (int, float)):
        # Handle milliseconds epoch (> 1e11) vs seconds epoch
        if val > 1e11:
            val = val / 1000.0
        return datetime.fromtimestamp(val, tz=timezone.utc)

    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)

    if isinstance(val, str):
        cleaned = val.strip()
        # Handle trailing Z for ISO-8601
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            # Fallback to standard formats
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(cleaned, fmt)
                    if dt.tzinfo is None:
                        return dt.replace(tzinfo=timezone.utc)
                    return dt.astimezone(timezone.utc)
                except ValueError:
                    continue
            raise ValueError(f"Unable to parse timestamp string: {val}")

    raise ValueError(f"Unsupported timestamp format: {type(val)}")


def derive_stream_health(
    metric_name: str,
    metric_value: float,
    explicit_health: str | None = None,
    explicit_severity: str | None = None,
) -> tuple[HealthState, Severity]:
    """Derives or validates health state and severity for a stream metric."""
    # 1. If explicitly provided and valid, map to enum
    health_enum = None
    if explicit_health:
        for hs in HealthState:
            if hs.value.lower() == explicit_health.lower():
                health_enum = hs
                break

    severity_enum = None
    if explicit_severity:
        for sv in Severity:
            if sv.value.lower() == explicit_severity.lower():
                severity_enum = sv
                break

    if health_enum and severity_enum:
        return health_enum, severity_enum

    # 2. Derive based on metric value for percentage/utilization metrics
    is_percent = "percent" in metric_name.lower() or "usage" in metric_name.lower()
    if is_percent:
        if metric_value >= 90.0:
            h = HealthState.POOR
            s = Severity.CRITICAL
        elif metric_value >= 75.0:
            h = HealthState.FAIR
            s = Severity.WARNING
        elif metric_value >= 50.0:
            h = HealthState.GOOD
            s = Severity.INFORMATIONAL
        else:
            h = HealthState.EXCELLENT
            s = Severity.INFORMATIONAL
    else:
        # Non-percentage metrics default to Good / Informational unless critical errors
        h = HealthState.GOOD
        s = Severity.INFORMATIONAL

    return (health_enum or h), (severity_enum or s)


def parse_telemetry_record(
    raw: dict,
    default_tenant: str = "tenant-001",
    default_collector: str = "collector-001",
    default_source: str = "src-stream",
) -> OutboundTelemetryEvent | None:
    """
    Parses a single raw dictionary, normalizes fields, enforces privacy allow-list,
    and returns a validated OutboundTelemetryEvent. Returns None if invalid.
    """
    if not isinstance(raw, dict):
        logger.warning(f"Skipping non-dictionary record: {raw}")
        return None

    try:
        # Resolve metric name (with common aliases)
        metric_name = raw.get("metric_name") or raw.get("name")
        if not metric_name or not isinstance(metric_name, str):
            logger.warning(f"Record rejected: missing valid metric_name in {raw}")
            return None

        # Resolve metric value
        raw_val = raw.get("metric_value", raw.get("value"))
        if raw_val is None:
            logger.warning(f"Record rejected: missing metric_value in {raw}")
            return None
        metric_value = float(raw_val)

        # Resolve timestamp
        raw_ts = raw.get("event_timestamp", raw.get("timestamp"))
        event_timestamp = normalize_timestamp(raw_ts)

        # Derive or validate health state & severity
        health_state, severity = derive_stream_health(
            metric_name=metric_name,
            metric_value=metric_value,
            explicit_health=raw.get("health_state"),
            explicit_severity=raw.get("severity"),
        )

        event_type = raw.get("event_type", EventType.METRIC)
        summary = raw.get("alert_summary") or f"{metric_name} reported value {metric_value}"

        candidate = {
            "event_id": str(raw.get("event_id") or f"evt-{uuid.uuid4().hex[:12]}"),
            "tenant_id": str(raw.get("tenant_id") or default_tenant),
            "collector_id": str(raw.get("collector_id") or default_collector),
            "source_id": str(raw.get("source_id") or default_source),
            "event_timestamp": event_timestamp,
            "event_type": event_type,
            "severity": severity,
            "metric_name": metric_name,
            "metric_value": metric_value,
            "health_state": health_state,
            "alert_summary": summary,
            # Extra fields in raw dictionary (e.g. raw logs, IPs) are passed to be stripped by filter_to_allow_list
            **{k: v for k, v in raw.items() if k not in ("metric_name", "metric_value")},
        }

        # Enforce full privacy pipeline: secret scrubbing, pseudonymization, allow-listing, and audit
        event, _ = enforce_privacy_policy(candidate)
        return event

    except Exception as exc:
        logger.warning(f"Failed to parse telemetry record: {exc} | raw={raw}")
        return None


def parse_stream_data(
    data: str | list | dict,
    default_tenant: str = "tenant-001",
    default_collector: str = "collector-001",
    default_source: str = "src-stream",
) -> tuple[list[OutboundTelemetryEvent], int]:
    """
    Parses JSON (string, list, or dict) or NDJSON (newline-separated JSON strings).
    Returns (valid_events, dropped_count).
    """
    valid_events: list[OutboundTelemetryEvent] = []
    dropped_count = 0

    if isinstance(data, dict):
        evt = parse_telemetry_record(data, default_tenant, default_collector, default_source)
        if evt:
            valid_events.append(evt)
        else:
            dropped_count += 1
        return valid_events, dropped_count

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                evt = parse_telemetry_record(item, default_tenant, default_collector, default_source)
                if evt:
                    valid_events.append(evt)
                else:
                    dropped_count += 1
            else:
                dropped_count += 1
        return valid_events, dropped_count

    if isinstance(data, str):
        content = data.strip()
        if not content:
            return [], 0

        # Try parsing as whole JSON array or single object
        if content.startswith(("[", "{")):
            try:
                parsed = json.loads(content)
                return parse_stream_data(parsed, default_tenant, default_collector, default_source)
            except json.JSONDecodeError:
                # Might be NDJSON with curly braces, fall through to line-by-line
                pass

        # Parse as NDJSON (line by line)
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                evt = parse_telemetry_record(record, default_tenant, default_collector, default_source)
                if evt:
                    valid_events.append(evt)
                else:
                    dropped_count += 1
            except json.JSONDecodeError:
                logger.warning(f"Malformed JSON line dropped: {line}")
                dropped_count += 1

    return valid_events, dropped_count


def parse_stream_file(
    file_path: str | Path,
    default_tenant: str = "tenant-001",
    default_collector: str = "collector-001",
    default_source: str = "src-stream",
) -> tuple[list[OutboundTelemetryEvent], int]:
    """Reads a JSON or NDJSON file from disk and parses it into valid telemetry events."""
    path = Path(file_path)
    if not path.is_file():
        logger.warning(f"Stream file not found: {path}")
        return [], 0

    try:
        text = path.read_text(encoding="utf-8")
        return parse_stream_data(text, default_tenant, default_collector, default_source)
    except Exception as exc:
        logger.error(f"Error reading stream file {path}: {exc}")
        return [], 1


def ingest_stream_to_outbox(
    source_data: str | Path | list | dict,
    outbox_db: Path | str | None = None,
    tenant_id: str = "tenant-001",
    collector_id: str = "collector-001",
    source_id: str = "src-stream",
) -> tuple[int, int]:
    """
    End-to-end stream ingestion helper:
    Parses stream data, validates against allow-list, and queues directly to SQLite outbox.
    Returns (queued_count, dropped_count).
    """
    if isinstance(source_data, (str, Path)) and Path(str(source_data)).is_file():
        events, dropped = parse_stream_file(source_data, tenant_id, collector_id, source_id)
    else:
        events, dropped = parse_stream_data(source_data, tenant_id, collector_id, source_id)

    queued = 0
    for evt in events:
        queue_outbound_event(evt, db_path=outbox_db)
        queued += 1

    return queued, dropped
