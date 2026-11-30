from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from shared.constants import HealthState, Severity, EventType, ALLOW_LISTED_FIELDS
from shared.schemas import OutboundTelemetryEvent, filter_to_allow_list

def test_valid_telemetry_event():
    valid_data = {
        "event_id": "evt-001",
        "tenant_id": "tenant-001",
        "collector_id": "collector-001",
        "source_id": "src-pseudo-17",
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": EventType.METRIC,
        "severity": Severity.WARNING,
        "metric_name": "cpu_usage_percent",
        "metric_value": 92.5,
        "health_state": HealthState.FAIR,
        "alert_summary": "Elevated CPU usage detected on node.",
    }
    event = OutboundTelemetryEvent(**valid_data)
    assert event.event_id == "evt-001"
    assert event.health_state == HealthState.FAIR

def test_rejects_unknown_fields():
    data_with_extras = {
        "event_id": "evt-002",
        "tenant_id": "tenant-001",
        "collector_id": "collector-001",
        "source_id": "src-01",
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "mem_usage",
        "metric_value": 88.0,
        "health_state": "Poor",
        "alert_summary": "High memory",
        "raw_log": "DEBUG 2026-11-20 connect ok",
        "api_key": "secret_key_12345",
    }
    with pytest.raises(ValidationError) as exc_info:
        OutboundTelemetryEvent(**data_with_extras)
    errors = str(exc_info.value)
    assert "extra_forbidden" in errors

def test_four_health_states():
    valid_states = ["Excellent", "Good", "Fair", "Poor"]
    for state in valid_states:
        HealthState(state)

    with pytest.raises(ValueError):
        HealthState("Healthy")  # Not one of the 4 defined states

def test_rejects_secrets_in_summary():
    bad_data = {
        "event_id": "evt-003",
        "tenant_id": "tenant-001",
        "collector_id": "collector-001",
        "source_id": "src-01",
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": "metric",
        "severity": "warning",
        "metric_name": "cpu",
        "metric_value": 50.0,
        "health_state": "Good",
        "alert_summary": "Failed login attempt with password=MySecretPassword123!",
    }
    with pytest.raises(ValidationError) as exc_info:
        OutboundTelemetryEvent(**bad_data)
    assert "alert_summary contains sensitive credentials/secrets" in str(exc_info.value)

def test_filter_to_allow_list():
    raw_incoming = {
        "event_id": "evt-100",
        "tenant_id": "tenant-001",
        "collector_id": "col-1",
        "source_id": "src-1",
        "metric_name": "disk_io",
        "metric_value": 12.4,
        "raw_payload": "{'user': 'alice', 'token': 'abc'}",
        "internal_ip": "10.0.0.4",
        "authorization": "Bearer secret_token_xyz",
    }
    filtered = filter_to_allow_list(raw_incoming)
    assert "raw_payload" not in filtered
    assert "internal_ip" not in filtered
    assert "authorization" not in filtered
    assert set(filtered.keys()).issubset(ALLOW_LISTED_FIELDS)
