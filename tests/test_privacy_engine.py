from datetime import datetime, timezone
import pytest

from shared.constants import HealthState, Severity, EventType, ALLOW_LISTED_FIELDS
from shared.schemas import OutboundTelemetryEvent
from collector.privacy.scrubber import scrub_text
from collector.privacy.pseudonymizer import (
    pseudonymize_identifier,
    sanitize_source_id,
    should_pseudonymize,
)
from collector.privacy.policy import (
    enforce_privacy_policy,
    get_recent_policy_decisions,
    clear_policy_decisions,
    POLICY_VERSION,
)
from collector.collector import create_outbound_events
from collector.stream_adapter import parse_telemetry_record


@pytest.fixture(autouse=True)
def clean_decisions():
    clear_policy_decisions()
    yield
    clear_policy_decisions()


def test_scrubber_detects_common_secret_formats():
    # 1. GitHub Token
    text, modified = scrub_text("Deployment failed: ghp_11112222333344445555666677778888")
    assert modified is True
    assert "[REDACTED_GITHUB_TOKEN]" in text
    assert "ghp_" not in text

    # 2. OpenAI / Stripe Secret Key
    text, modified = scrub_text("Authentication error with sk_live_99998888777766665555")
    assert modified is True
    assert "[REDACTED_API_KEY]" in text
    assert "sk_live_" not in text

    # 3. AWS Access Key
    text, modified = scrub_text("Invalid credentials for AKIAIOSFODNN7EXAMPLE")
    assert modified is True
    assert "[REDACTED_AWS_KEY]" in text
    assert "AKIA" not in text

    # 4. Bearer Token
    text, modified = scrub_text("Failed auth with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret")
    assert modified is True
    assert "[REDACTED_SECRET]" in text
    assert "eyJhbGci" not in text

    # 5. Basic Auth
    text, modified = scrub_text("Failed auth with Basic dXNlcjpwYXNzd29yZDEyMw==")
    assert modified is True
    assert "[REDACTED_SECRET]" in text

    # 6. Private Key block
    priv_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----"
    text, modified = scrub_text(f"Key loaded: {priv_key}")
    assert modified is True
    assert "[REDACTED_PRIVATE_KEY]" in text
    assert "BEGIN RSA" not in text

    # 7. Safe text unmodified
    safe_text, modified = scrub_text("CPU utilization at 85.0%")
    assert modified is False
    assert safe_text == "CPU utilization at 85.0%"


def test_pseudonym_consistency_with_same_salt():
    salt = b"test-salt-alpha-123"
    raw_node = "k8s-worker-node-04.internal.corp"

    pseudo_1 = pseudonymize_identifier(raw_node, salt=salt)
    pseudo_2 = pseudonymize_identifier(raw_node, salt=salt)

    assert pseudo_1.startswith("src-pseudo-")
    assert pseudo_1 == pseudo_2


def test_pseudonym_changes_with_salt_rotation():
    raw_node = "db-primary-host.internal"
    salt_1 = b"salt-rotation-v1"
    salt_2 = b"salt-rotation-v2"

    pseudo_1 = pseudonymize_identifier(raw_node, salt=salt_1)
    pseudo_2 = pseudonymize_identifier(raw_node, salt=salt_2)

    assert pseudo_1 != pseudo_2
    assert pseudo_1.startswith("src-pseudo-")
    assert pseudo_2.startswith("src-pseudo-")


def test_should_pseudonymize_detects_host_and_ip():
    assert should_pseudonymize("192.168.1.100") is True
    assert should_pseudonymize("10.0.0.1") is True
    assert should_pseudonymize("worker-01.internal") is True
    assert should_pseudonymize("node-compute-east") is True
    assert should_pseudonymize("host-prod-db") is True

    # Already pseudonymized or generic tags should not re-pseudonymize
    assert sanitize_source_id("src-pseudo-a1b2c3d4e5") == "src-pseudo-a1b2c3d4e5"
    assert should_pseudonymize("app-metric") is False


def test_privacy_policy_enforcement_and_audit():
    salt = b"audit-test-salt"
    candidate = {
        "event_id": "evt-privacy-001",
        "tenant_id": "tenant-001",
        "collector_id": "collector-001",
        "source_id": "192.168.1.55",  # Raw IP -> must be pseudonymized
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": EventType.METRIC,
        "severity": Severity.INFORMATIONAL,
        "metric_name": "cpu_usage_percent",
        "metric_value": 45.0,
        "health_state": HealthState.EXCELLENT,
        "alert_summary": "Worker report: ghp_11112222333344445555666677778888",
        # Sensitive local fields that MUST be rejected
        "raw_hostname": "victim-machine.lan",
        "internal_ip": "10.0.0.5",
        "auth_token": "secret-token-12345",
    }

    event, decision = enforce_privacy_policy(candidate, salt=salt)

    # 1. Event verification
    assert isinstance(event, OutboundTelemetryEvent)
    assert event.source_id.startswith("src-pseudo-")
    assert "192.168.1.55" not in event.source_id
    assert "[REDACTED_GITHUB_TOKEN]" in event.alert_summary
    assert "ghp_" not in event.alert_summary
    assert not hasattr(event, "raw_hostname")
    assert not hasattr(event, "internal_ip")
    assert not hasattr(event, "auth_token")

    # 2. Decision audit verification
    assert decision.policy_version == POLICY_VERSION
    assert decision.was_pseudonymized is True
    assert "alert_summary" in decision.scrubbed_fields
    assert set(decision.rejected_fields) == {"raw_hostname", "internal_ip", "auth_token"}
    # Verify secret values are NEVER in rejected_fields
    assert "secret-token-12345" not in decision.rejected_fields
    assert "10.0.0.5" not in decision.rejected_fields

    # 3. Decision recorded in history
    recent = get_recent_policy_decisions()
    assert len(recent) == 1
    assert recent[0].event_id == "evt-privacy-001"


def test_psutil_pipeline_runs_through_privacy_engine():
    raw_psutil_data = {
        "cpu_percent": 35.0,
        "memory_percent": 45.0,
        "disk_percent": 55.0,
        "net_bytes_sent": 1000.0,
        "net_bytes_recv": 2000.0,
        "raw_hostname": "secret-workstation-name",
        "raw_interfaces": ["eth0", "wlan0"],
    }

    events = create_outbound_events(raw_psutil_data, source_id="node-prod-01")
    assert len(events) == 5

    # All events must have pseudonymized source_id and zero raw host data
    for evt in events:
        assert evt.source_id.startswith("src-pseudo-")
        assert not hasattr(evt, "raw_hostname")
        assert not hasattr(evt, "raw_interfaces")

    # Audit records must show rejected fields
    decisions = get_recent_policy_decisions()
    assert len(decisions) >= 5
    for d in decisions[-5:]:
        assert "raw_hostname" in d.rejected_fields
        assert "raw_interfaces" in d.rejected_fields


def test_stream_pipeline_runs_through_privacy_engine():
    stream_record = {
        "metric_name": "worker_pool_capacity",
        "metric_value": 80.0,
        "source_id": "10.240.0.12",
        "alert_summary": "Token refreshed: sk_live_12345123451234512345",
        "database_password": "super_secret_db_password",
    }

    event = parse_telemetry_record(stream_record)
    assert event is not None
    assert event.source_id.startswith("src-pseudo-")
    assert "[REDACTED_API_KEY]" in event.alert_summary
    assert not hasattr(event, "database_password")

    # Decision audits
    decisions = get_recent_policy_decisions()
    assert len(decisions) >= 1
    latest = decisions[-1]
    assert "database_password" in latest.rejected_fields
    assert "alert_summary" in latest.scrubbed_fields
    assert latest.was_pseudonymized is True
