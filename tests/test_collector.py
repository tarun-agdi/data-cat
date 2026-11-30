from collector.collector import collect_raw_metrics, create_outbound_events, derive_health_state
from shared.constants import HealthState, Severity, ALLOW_LISTED_FIELDS
from shared.schemas import OutboundTelemetryEvent

def test_collect_raw_metrics():
    raw = collect_raw_metrics()
    assert "cpu_percent" in raw
    assert "memory_percent" in raw
    assert "disk_percent" in raw
    assert "net_bytes_sent" in raw
    assert "net_bytes_recv" in raw
    assert "raw_hostname" in raw  # Present locally

def test_derive_health_state():
    state, sev = derive_health_state(95.0, 50.0, 20.0)
    assert state == HealthState.POOR
    assert sev == Severity.CRITICAL

    state, sev = derive_health_state(78.0, 30.0, 40.0)
    assert state == HealthState.FAIR
    assert sev == Severity.WARNING

    state, sev = derive_health_state(55.0, 40.0, 20.0)
    assert state == HealthState.GOOD
    assert sev == Severity.INFORMATIONAL

    state, sev = derive_health_state(25.0, 30.0, 20.0)
    assert state == HealthState.EXCELLENT
    assert sev == Severity.INFORMATIONAL

def test_create_outbound_events_filters_sensitive_data():
    mock_raw = {
        "cpu_percent": 45.0,
        "memory_percent": 60.0,
        "disk_percent": 50.0,
        "net_bytes_sent": 102400.0,
        "net_bytes_recv": 204800.0,
        "raw_hostname": "super-secret-corp-server",
        "raw_interfaces": ["eth0", "192.168.1.50"],
    }
    events = create_outbound_events(mock_raw, tenant_id="tenant-xyz", collector_id="col-99")
    assert len(events) == 5

    for event in events:
        assert isinstance(event, OutboundTelemetryEvent)
        event_dict = event.model_dump()

        # All fields must be inside the allow-list
        assert set(event_dict.keys()).issubset(ALLOW_LISTED_FIELDS)

        # Sensitive local information must not be present
        assert "raw_hostname" not in event_dict
        assert "raw_interfaces" not in event_dict
        assert "super-secret-corp-server" not in str(event_dict)
