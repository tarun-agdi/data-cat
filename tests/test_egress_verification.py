from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from collector.collector import create_outbound_events
from collector.outbox import (
    init_outbox,
    queue_outbound_event,
    get_pending_events,
    get_audit_record,
    list_egress_audits,
    mark_outbox_status,
)
from collector.sender import send_payload, flush_outbox
from collector.privacy.policy import enforce_privacy_policy, clear_policy_decisions

TEST_TOKEN = "phase3-test-token"
BACKEND_URL = "http://testserver/api/v1/telemetry"

@pytest.fixture(autouse=True)
def setup_test_env(tmp_path, monkeypatch):
    clear_policy_decisions()
    backend_db = tmp_path / "backend_telemetry.db"
    outbox_db = tmp_path / "collector_outbox.db"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", backend_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(backend_db)
    init_outbox(outbox_db)

    return {"backend_db": backend_db, "outbox_db": outbox_db}

def get_client():
    return TestClient(app, base_url="http://testserver")

def test_matching_sender_and_backend_hashes(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    client = get_client()

    raw = {
        "cpu_percent": 42.0,
        "memory_percent": 55.0,
        "disk_percent": 30.0,
        "net_bytes_sent": 1000.0,
        "net_bytes_recv": 2000.0,
    }
    event = create_outbound_events(raw)[0]
    payload_str = event.model_dump_json()
    expected_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    ok, status_code = send_payload(
        event_id=event.event_id,
        exact_payload_str=payload_str,
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )

    assert ok is True
    assert status_code == 201

    # Verify audit record contains matching hash and valid server receipt
    audit = get_audit_record(event.event_id, db_path=outbox_db)
    assert audit is not None
    assert audit["payload_hash"] == expected_hash
    assert audit["received_sha256"] == expected_hash
    assert audit["server_receipt_id"].startswith("rcpt-")
    assert audit["delivery_status"] == "delivered"

def test_hash_mismatch_rejection(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]

    # Mock server that returns a corrupt or mismatched received hash
    def corrupt_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201,
            json={
                "status": "accepted",
                "event_id": "evt-corrupt",
                "server_receipt_id": "rcpt-corrupt-001",
                "received_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "delivery_status": "delivered",
            },
        )

    mock_client = httpx.Client(transport=httpx.MockTransport(corrupt_transport))
    payload_str = '{"event_id": "evt-corrupt", "metric_value": 50.0}'

    ok, status_code = send_payload(
        event_id="evt-corrupt",
        exact_payload_str=payload_str,
        endpoint_url="http://corrupt-backend/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        db_path=outbox_db,
    )

    # Hash mismatch must cause delivery failure
    assert ok is False

    audit = get_audit_record("evt-corrupt", db_path=outbox_db)
    assert audit is not None
    assert audit["delivery_status"] == "failed"
    assert audit["server_receipt_id"] == "rcpt-corrupt-001"
    assert audit["received_sha256"] == "0000000000000000000000000000000000000000000000000000000000000000"
    assert audit["payload_hash"] != audit["received_sha256"]

def test_duplicate_event_returns_receipt_and_treated_as_delivered(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    client = get_client()

    raw = {
        "cpu_percent": 15.0,
        "memory_percent": 25.0,
        "disk_percent": 35.0,
        "net_bytes_sent": 500.0,
        "net_bytes_recv": 600.0,
    }
    event = create_outbound_events(raw)[0]
    payload_str = event.model_dump_json()

    # First send -> 201
    ok1, code1 = send_payload(
        event_id=event.event_id,
        exact_payload_str=payload_str,
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert ok1 is True
    assert code1 == 201

    # Second send -> 409 Conflict with duplicate receipt
    ok2, code2 = send_payload(
        event_id=event.event_id,
        exact_payload_str=payload_str,
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert ok2 is True
    assert code2 == 409

    audit = get_audit_record(event.event_id, db_path=outbox_db)
    assert audit["delivery_status"] == "delivered"
    assert audit["response_status"] == 409
    assert audit["server_receipt_id"].startswith("rcpt-")

def test_exponential_backoff_and_5xx_retry(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    attempts = 0

    def flaking_server(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            # 503 Service Unavailable for first 2 attempts
            return httpx.Response(503, text="Service Unavailable")
        # 3rd attempt succeeds
        p_bytes = request.read()
        p_hash = hashlib.sha256(p_bytes).hexdigest()
        return httpx.Response(
            201,
            json={
                "status": "accepted",
                "event_id": "evt-flaky",
                "server_receipt_id": "rcpt-recovered",
                "received_sha256": p_hash,
                "delivery_status": "delivered",
            },
        )

    mock_client = httpx.Client(transport=httpx.MockTransport(flaking_server))
    payload_str = '{"event_id": "evt-flaky", "metric_value": 75.0}'

    ok, code = send_payload(
        event_id="evt-flaky",
        exact_payload_str=payload_str,
        endpoint_url="http://flaky-backend/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        max_retries=3,
        retry_delay=0.01,
        db_path=outbox_db,
    )

    assert ok is True
    assert code == 201
    assert attempts == 3

def test_permanent_client_error_rejected_without_infinite_retry(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    attempts = 0

    def bad_request_server(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(422, json={"detail": "Schema validation failed"})

    mock_client = httpx.Client(transport=httpx.MockTransport(bad_request_server))

    ok, code = send_payload(
        event_id="evt-bad-client",
        exact_payload_str='{"event_id": "evt-bad-client"}',
        endpoint_url="http://mock/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        max_retries=5,
        retry_delay=0.01,
        db_path=outbox_db,
    )

    assert ok is False
    assert code == 422
    # Non-retryable client error must terminate immediately on attempt 1
    assert attempts == 1

    audit = get_audit_record("evt-bad-client", db_path=outbox_db)
    assert audit["delivery_status"] == "rejected"
    assert audit["response_status"] == 422

def test_pending_event_recovery_after_restart(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    client = get_client()

    raw = {
        "cpu_percent": 33.0,
        "memory_percent": 44.0,
        "disk_percent": 55.0,
        "net_bytes_sent": 100.0,
        "net_bytes_recv": 200.0,
    }
    events = create_outbound_events(raw)
    for evt in events:
        queue_outbound_event(evt, db_path=outbox_db)

    # Simulate 5 events pending
    pending = get_pending_events(db_path=outbox_db)
    assert len(pending) == 5

    # Simulate restart by reinitializing connection and calling flush_outbox
    delivered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )

    assert delivered == 5
    # All recovered and delivered
    assert len(get_pending_events(db_path=outbox_db)) == 0

def test_privacy_and_egress_audit_persistence(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    client = get_client()

    # Pass an event through the privacy engine that scrubs a secret and rejects a host field
    candidate = {
        "event_id": "evt-audit-verify-01",
        "tenant_id": "tenant-001",
        "collector_id": "col-001",
        "source_id": "192.168.1.99",
        "event_timestamp": datetime.now(timezone.utc),
        "event_type": "metric",
        "severity": "warning",
        "metric_name": "cpu_usage_percent",
        "metric_value": 82.0,
        "health_state": "Fair",
        "alert_summary": "Alert: ghp_11112222333344445555666677778888",
        "raw_hostname": "workstation-xyz",
        "internal_ip": "10.0.1.1",
    }
    event, decision = enforce_privacy_policy(candidate)
    queue_outbound_event(event, db_path=outbox_db)

    delivered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert delivered == 1

    audit = get_audit_record("evt-audit-verify-01", db_path=outbox_db)
    assert audit is not None
    assert audit["policy_version"] == "1.0.0"
    assert "raw_hostname" in audit["rejected_fields"]
    assert "internal_ip" in audit["rejected_fields"]
    assert "alert_summary" in audit["scrubbed_fields"]
    assert audit["server_receipt_id"].startswith("rcpt-")
    assert audit["received_sha256"] == audit["payload_hash"]
    # Verify no raw secret is stored in audit
    assert "ghp_" not in audit["exact_payload"]
    assert "ghp_" not in audit["scrubbed_fields"]
    assert "workstation-xyz" not in audit["rejected_fields"]
