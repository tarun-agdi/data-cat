from datetime import datetime, timezone, timedelta
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from collector.agent import run_agent_cycle
from collector.outbox import init_outbox
from collector.sender import send_heartbeat

TEST_TOKEN = "heartbeat-test-token"
HEARTBEAT_URL = "http://testserver/api/v1/collectors/heartbeat"
TELEMETRY_URL = "http://testserver/api/v1/telemetry"

@pytest.fixture(autouse=True)
def setup_test_env(tmp_path, monkeypatch):
    backend_db = tmp_path / "backend_telemetry.db"
    outbox_db = tmp_path / "collector_outbox.db"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", backend_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(backend_db)
    init_outbox(outbox_db)

    return {
        "backend_db": backend_db,
        "outbox_db": outbox_db,
    }

@pytest.fixture
def client():
    with TestClient(app, base_url="http://testserver") as test_client:
        test_client.headers["X-Collector-Token"] = TEST_TOKEN
        yield test_client

def test_heartbeat_authenticated_success(client):
    payload = {"collector_id": "col-alpha", "tenant_id": "tenant-001"}
    response = client.post("/api/v1/collectors/heartbeat", json=payload)
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "collector_id": "col-alpha"}

    # Verify listing shows collector as online for this tenant
    list_res = client.get("/api/v1/collectors?tenant_id=tenant-001")
    assert list_res.status_code == 200
    collectors = list_res.json()["collectors"]
    assert len(collectors) == 1
    assert collectors[0]["collector_id"] == "col-alpha"
    assert collectors[0]["status"] == "online"

def test_heartbeat_missing_or_invalid_token():
    unauth_client = TestClient(app, base_url="http://testserver")
    payload = {"collector_id": "col-unauth", "tenant_id": "tenant-001"}

    # No token
    res1 = unauth_client.post("/api/v1/collectors/heartbeat", json=payload)
    assert res1.status_code == 401

    # Invalid token
    res2 = unauth_client.post(
        "/api/v1/collectors/heartbeat",
        json=payload,
        headers={"X-Collector-Token": "bad-token"},
    )
    assert res2.status_code == 401

def test_get_collectors_missing_or_invalid_token():
    unauth_client = TestClient(app, base_url="http://testserver")

    # Missing token
    res1 = unauth_client.get("/api/v1/collectors?tenant_id=tenant-001")
    assert res1.status_code == 401

    # Invalid token
    res2 = unauth_client.get(
        "/api/v1/collectors?tenant_id=tenant-001",
        headers={"X-Collector-Token": "invalid-token"},
    )
    assert res2.status_code == 401

def test_get_collectors_tenant_isolation(client, setup_test_env):
    backend_db = setup_test_env["backend_db"]

    # Register collectors for two distinct tenants
    database.record_heartbeat("col-tenant-1", "tenant-001", db_path=backend_db)
    database.record_heartbeat("col-tenant-2", "tenant-002", db_path=backend_db)

    # Query tenant-001: must return only tenant-001's collector
    res1 = client.get("/api/v1/collectors?tenant_id=tenant-001")
    assert res1.status_code == 200
    cols1 = res1.json()["collectors"]
    assert len(cols1) == 1
    assert cols1[0]["collector_id"] == "col-tenant-1"
    assert cols1[0]["tenant_id"] == "tenant-001"

    # Query tenant-002: must return only tenant-002's collector
    res2 = client.get("/api/v1/collectors?tenant_id=tenant-002")
    assert res2.status_code == 200
    cols2 = res2.json()["collectors"]
    assert len(cols2) == 1
    assert cols2[0]["collector_id"] == "col-tenant-2"
    assert cols2[0]["tenant_id"] == "tenant-002"

    # Query non-existent tenant: returns empty list (no leakage)
    res3 = client.get("/api/v1/collectors?tenant_id=tenant-unknown")
    assert res3.status_code == 200
    assert len(res3.json()["collectors"]) == 0

def test_collector_offline_after_60_seconds(client, setup_test_env):
    backend_db = setup_test_env["backend_db"]

    # Insert collector with a timestamp from 90 seconds ago
    old_time = datetime.now(timezone.utc) - timedelta(seconds=90)
    database.record_heartbeat("col-stale", "tenant-001", timestamp=old_time, db_path=backend_db)

    # When querying, offline status must be dynamically evaluated
    res = client.get("/api/v1/collectors?tenant_id=tenant-001")
    assert res.status_code == 200
    collectors = res.json()["collectors"]
    assert len(collectors) == 1
    assert collectors[0]["collector_id"] == "col-stale"
    assert collectors[0]["status"] == "offline"

def test_agent_heartbeat_failure_does_not_halt_metrics(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]

    def dead_hb_transport(request: httpx.Request):
        if "heartbeat" in str(request.url):
            raise httpx.ConnectError("Heartbeat endpoint unreachable", request=request)
        return httpx.Response(201, json={"status": "accepted", "event_id": "evt-ok"})

    mock_client = httpx.Client(transport=httpx.MockTransport(dead_hb_transport))

    # Agent runs cycle with failed heartbeat: must still collect and queue metrics
    queued, delivered = run_agent_cycle(
        backend_url="http://testserver/api/v1/telemetry",
        heartbeat_url="http://testserver/api/v1/collectors/heartbeat",
        token=TEST_TOKEN,
        outbox_db=outbox_db,
        client=mock_client,
    )

    assert queued == 5
    assert delivered == 5
