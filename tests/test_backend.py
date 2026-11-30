from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient
from backend.app import app
from backend import database

TEST_TOKEN = "dev-secret-token"

@pytest.fixture(autouse=True)
def setup_test_db(tmp_path, monkeypatch):
    test_db = tmp_path / "test_telemetry.db"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", test_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")
    database.init_db(test_db)
    yield

@pytest.fixture
def client():
    with TestClient(app) as test_client:
        test_client.headers["X-Collector-Token"] = TEST_TOKEN
        yield test_client

def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "data-cat-saas-core"}

def test_ingest_valid_telemetry(client):
    payload = {
        "event_id": "evt-101",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "srv-db",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "warning",
        "metric_name": "cpu_usage",
        "metric_value": 85.5,
        "health_state": "Good",
        "alert_summary": "CPU elevated above baseline",
    }
    response = client.post("/api/v1/telemetry", json=payload)
    assert response.status_code == 201
    assert response.json()["status"] == "accepted"

    # Verify retrieval
    get_res = client.get("/api/v1/telemetry")
    assert get_res.status_code == 200
    events = get_res.json()["events"]
    assert len(events) == 1
    assert events[0]["event_id"] == "evt-101"

def test_ingest_duplicate_event_returns_409(client):
    payload = {
        "event_id": "evt-duplicate",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "srv-web",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "informational",
        "metric_name": "mem_usage",
        "metric_value": 40.0,
        "health_state": "Excellent",
        "alert_summary": "Normal operation",
    }
    res1 = client.post("/api/v1/telemetry", json=payload)
    assert res1.status_code == 201

    res2 = client.post("/api/v1/telemetry", json=payload)
    assert res2.status_code == 409
    assert "already exists" in res2.json()["detail"]

def test_ingest_rejects_extra_fields_and_secrets(client):
    payload = {
        "event_id": "evt-102",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "srv-db",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu",
        "metric_value": 99.0,
        "health_state": "Poor",
        "alert_summary": "Crash log",
        "raw_payload": "SELECT * FROM users WHERE password='xyz'",
    }
    response = client.post("/api/v1/telemetry", json=payload)
    assert response.status_code == 422
