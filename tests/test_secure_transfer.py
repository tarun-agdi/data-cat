import hashlib
import json
from datetime import datetime, timezone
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
)
from collector.sender import send_payload, flush_outbox

TEST_TOKEN = "secure-collector-token-xyz"
BACKEND_URL = "http://testserver/api/v1/telemetry"

@pytest.fixture(autouse=True)
def setup_env_and_dbs(tmp_path, monkeypatch):
    test_backend_db = tmp_path / "backend_telemetry.db"
    test_outbox_db = tmp_path / "collector_outbox.db"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", test_backend_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(test_backend_db)
    init_outbox(test_outbox_db)

    return {
        "backend_db": test_backend_db,
        "outbox_db": test_outbox_db,
    }

def get_test_client():
    return TestClient(app, base_url="http://testserver")

def test_token_rejection_missing_or_invalid():
    client = get_test_client()

    valid_payload = {
        "event_id": "evt-auth-1",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "informational",
        "metric_name": "cpu_usage",
        "metric_value": 30.0,
        "health_state": "Excellent",
        "alert_summary": "All good",
    }

    # 1. Missing token
    res_no_token = client.post("/api/v1/telemetry", json=valid_payload)
    assert res_no_token.status_code == 401
    assert "Missing or invalid" in res_no_token.json()["detail"]

    # 2. Invalid token
    res_bad_token = client.post(
        "/api/v1/telemetry",
        json=valid_payload,
        headers={"X-Collector-Token": "wrong-token"},
    )
    assert res_bad_token.status_code == 401

    # 3. Valid token succeeds
    res_good_token = client.post(
        "/api/v1/telemetry",
        json=valid_payload,
        headers={"X-Collector-Token": TEST_TOKEN},
    )
    assert res_good_token.status_code == 201

def test_successful_delivery_and_exact_audit_match(setup_env_and_dbs):
    outbox_db = setup_env_and_dbs["outbox_db"]
    client = get_test_client()

    raw_metrics = {
        "cpu_percent": 35.0,
        "memory_percent": 45.0,
        "disk_percent": 40.0,
        "net_bytes_sent": 5000.0,
        "net_bytes_recv": 8000.0,
        "raw_hostname": "secret-internal-host",
    }
    events = create_outbound_events(raw_metrics)
    target_event = events[0]
    expected_bytes = target_event.model_dump_json().encode("utf-8")
    expected_hash = hashlib.sha256(expected_bytes).hexdigest()

    # Queue in outbox
    queue_outbound_event(target_event, db_path=outbox_db)

    # Deliver via outbox
    delivered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert delivered == 1

    # Inspect egress audit record
    audit = get_audit_record(target_event.event_id, db_path=outbox_db)
    assert audit is not None
    assert audit["event_id"] == target_event.event_id
    assert audit["delivery_status"] == "delivered"
    assert audit["response_status"] == 201
    assert audit["destination"] == BACKEND_URL
    assert audit["payload_hash"] == expected_hash

    # Check exact byte/field match
    audited_payload = json.loads(audit["exact_payload"])
    assert audited_payload == target_event.model_dump(mode="json")
    # Verify raw sensitive host data never leaked into audit or outbound payload
    assert "raw_hostname" not in audit["exact_payload"]

def test_sha256_hash_matches_exact_transmitted_bytes(setup_env_and_dbs):
    outbox_db = setup_env_and_dbs["outbox_db"]
    received_bytes = None

    def capture_transport_handler(request: httpx.Request) -> httpx.Response:
        nonlocal received_bytes
        received_bytes = request.read()
        return httpx.Response(201, json={"status": "accepted", "event_id": "evt-hash-verify"})

    mock_client = httpx.Client(transport=httpx.MockTransport(capture_transport_handler))
    payload_str = '{"event_id": "evt-hash-verify", "metric_value": 77.2}'

    ok, code = send_payload(
        event_id="evt-hash-verify",
        exact_payload_str=payload_str,
        endpoint_url="http://mock-saas/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        db_path=outbox_db,
    )
    assert ok is True
    assert code == 201
    assert received_bytes == payload_str.encode("utf-8")

    # Local audit inspection verification
    audits = list_egress_audits(db_path=outbox_db)
    assert len(audits) >= 1
    target_audit = audits[0]
    assert target_audit["event_id"] == "evt-hash-verify"
    assert target_audit["destination"] == "http://mock-saas/api/v1/telemetry"
    assert target_audit["payload_hash"] == hashlib.sha256(received_bytes).hexdigest()
    assert target_audit["delivery_status"] == "delivered"

def test_failed_transmission_audited_with_hash(setup_env_and_dbs):
    outbox_db = setup_env_and_dbs["outbox_db"]

    def dead_transport(request: httpx.Request):
        raise httpx.ConnectError("Network dropped", request=request)

    mock_client = httpx.Client(transport=httpx.MockTransport(dead_transport))
    payload_str = '{"event_id": "evt-failed-audit", "value": 12.0}'
    expected_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    ok, code = send_payload(
        event_id="evt-failed-audit",
        exact_payload_str=payload_str,
        endpoint_url="http://dead-backend/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        max_retries=2,
        retry_delay=0.01,
        db_path=outbox_db,
    )
    assert ok is False

    audit = get_audit_record("evt-failed-audit", db_path=outbox_db)
    assert audit is not None
    assert audit["payload_hash"] == expected_hash
    assert audit["destination"] == "http://dead-backend/api/v1/telemetry"
    assert audit["delivery_status"] == "failed"

def test_duplicate_handling_409_treated_as_delivered(setup_env_and_dbs):
    outbox_db = setup_env_and_dbs["outbox_db"]
    client = get_test_client()

    raw_metrics = {
        "cpu_percent": 25.0,
        "memory_percent": 35.0,
        "disk_percent": 30.0,
        "net_bytes_sent": 1000.0,
        "net_bytes_recv": 2000.0,
    }
    event = create_outbound_events(raw_metrics)[0]
    payload_str = event.model_dump_json()

    # First send: 201 Created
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

    # Second send (retry/replay): 409 Conflict -> must be treated as successfully delivered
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

def test_retry_on_connection_failure(setup_env_and_dbs):
    outbox_db = setup_env_and_dbs["outbox_db"]
    attempts = 0

    def mock_transport_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise httpx.ConnectError("Simulated network outage", request=request)
        return httpx.Response(201, json={"status": "accepted", "event_id": "evt-retry"})

    mock_client = httpx.Client(transport=httpx.MockTransport(mock_transport_handler))

    ok, code = send_payload(
        event_id="evt-retry",
        exact_payload_str='{"event_id": "evt-retry"}',
        endpoint_url="http://mock-backend/api/v1/telemetry",
        token=TEST_TOKEN,
        client=mock_client,
        max_retries=3,
        retry_delay=0.01,
        db_path=outbox_db,
    )

    assert ok is True
    assert code == 201
    assert attempts == 3  # Failed twice, succeeded on 3rd attempt

def test_outage_recovery_resumption_and_database_reopen(setup_env_and_dbs):
    """Verifies that events survive outages, DB reopens, and are retried on reconnect."""
    outbox_db = setup_env_and_dbs["outbox_db"]

    raw_metrics = {
        "cpu_percent": 60.0,
        "memory_percent": 70.0,
        "disk_percent": 50.0,
        "net_bytes_sent": 2000.0,
        "net_bytes_recv": 4000.0,
    }
    event = create_outbound_events(raw_metrics)[0]
    original_payload_str = event.model_dump_json()

    # 1. Queue event into outbox
    queue_outbound_event(event, db_path=outbox_db)

    # 2. Simulate complete backend outage (all attempts fail with ConnectError)
    def dead_backend_handler(request: httpx.Request):
        raise httpx.ConnectError("Backend offline", request=request)

    offline_client = httpx.Client(transport=httpx.MockTransport(dead_backend_handler))

    delivered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=offline_client,
        db_path=outbox_db,
    )
    assert delivered == 0

    # Verify event failed but is preserved in SQLite with hash and destination
    audit = get_audit_record(event.event_id, db_path=outbox_db)
    assert audit is not None
    assert audit["delivery_status"] == "failed"
    assert audit["payload_hash"] == hashlib.sha256(original_payload_str.encode("utf-8")).hexdigest()

    # 3. Simulate process restart / DB reopen
    pending_after_restart = get_pending_events(db_path=outbox_db)
    assert len(pending_after_restart) == 1
    assert pending_after_restart[0]["event_id"] == event.event_id
    assert pending_after_restart[0]["payload_json"] == original_payload_str  # Payload strictly preserved

    # 4. Backend recovers -> flush succeeds
    online_client = get_test_client()
    delivered_recovered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=online_client,
        db_path=outbox_db,
    )
    assert delivered_recovered == 1

    # Verify audit is now updated to delivered
    audit_recovered = get_audit_record(event.event_id, db_path=outbox_db)
    assert audit_recovered["delivery_status"] == "delivered"
    assert audit_recovered["response_status"] == 201

    # 5. Subsequent flush does not re-send delivered events
    delivered_subsequent = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=online_client,
        db_path=outbox_db,
    )
    assert delivered_subsequent == 0
    assert len(get_pending_events(db_path=outbox_db)) == 0
