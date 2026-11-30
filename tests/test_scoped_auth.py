from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database

ADMIN_KEY = "test-super-secret-admin-key"

@pytest.fixture(autouse=True)
def setup_auth_env(tmp_path, monkeypatch):
    test_db = tmp_path / "backend_scoped_auth.db"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", test_db)
    monkeypatch.setenv("DATA_CAT_ADMIN_KEY", ADMIN_KEY)
    # Ensure legacy auth is DISABLED by default
    monkeypatch.delenv("DATA_CAT_ENABLE_LEGACY_AUTH", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    database.init_db(test_db)
    return {"backend_db": test_db}

def get_client():
    return TestClient(app, base_url="http://testserver")

def test_collector_registration_requires_admin_key():
    client = get_client()
    payload = {"collector_id": "col-reg-1", "tenant_id": "tenant-001"}

    # 1. No admin key
    res_no_auth = client.post("/api/v1/collectors/register", json=payload)
    assert res_no_auth.status_code == 401

    # 2. Invalid admin key
    res_bad_auth = client.post(
        "/api/v1/collectors/register",
        json=payload,
        headers={"X-Admin-Key": "wrong-key"},
    )
    assert res_bad_auth.status_code == 401

    # 3. Valid admin key succeeds
    res_ok = client.post(
        "/api/v1/collectors/register",
        json=payload,
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert res_ok.status_code == 201
    data = res_ok.json()
    assert data["status"] == "registered"
    assert data["collector_id"] == "col-reg-1"
    assert data["tenant_id"] == "tenant-001"
    assert data["token"].startswith("dcat_tok_")

    # Verify duplicate registration is rejected with 409
    res_dup = client.post(
        "/api/v1/collectors/register",
        json=payload,
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert res_dup.status_code == 409

def test_token_hash_stored_not_raw_token(setup_auth_env):
    test_db = setup_auth_env["backend_db"]
    client = get_client()

    res = client.post(
        "/api/v1/collectors/register",
        json={"collector_id": "col-secure-hash", "tenant_id": "tenant-alpha"},
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    raw_token = res.json()["token"]
    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    # Query database directly to inspect stored record
    record = database.get_registered_collector_by_id("col-secure-hash", db_path=test_db)
    assert record is not None
    assert record["collector_id"] == "col-secure-hash"
    assert record["tenant_id"] == "tenant-alpha"
    # Raw token must NEVER be stored in the database
    assert record["token_hash"] == expected_hash
    assert record["token_hash"] != raw_token
    assert record["status"] == "active"

def test_scoped_collector_authentication_and_tenant_enforcement():
    client = get_client()

    # Register collector A for tenant-A
    res_a = client.post(
        "/api/v1/collectors/register",
        json={"collector_id": "col-A", "tenant_id": "tenant-A"},
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    token_a = res_a.json()["token"]

    # 1. Telemetry ingestion with valid scoped token and matching tenant -> 201
    telemetry_a = {
        "event_id": "evt-scoped-1",
        "tenant_id": "tenant-A",
        "collector_id": "col-A",
        "source_id": "src-A",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "informational",
        "metric_name": "cpu_usage",
        "metric_value": 30.0,
        "health_state": "Excellent",
        "alert_summary": "All good",
    }
    res_tel = client.post(
        "/api/v1/telemetry",
        json=telemetry_a,
        headers={"X-Collector-Token": token_a},
    )
    assert res_tel.status_code == 201

    # 2. Cross-tenant attempt: collector A tries to submit data claiming tenant-B -> 403 Forbidden
    telemetry_spoofed = dict(telemetry_a, event_id="evt-scoped-2", tenant_id="tenant-B")
    res_spoof = client.post(
        "/api/v1/telemetry",
        json=telemetry_spoofed,
        headers={"X-Collector-Token": token_a},
    )
    assert res_spoof.status_code == 403
    assert "Tenant mismatch" in res_spoof.json()["detail"]

    # 3. Spoofed collector ID -> 403 Forbidden
    telemetry_bad_col = dict(telemetry_a, event_id="evt-scoped-3", collector_id="col-other")
    res_bad_col = client.post(
        "/api/v1/telemetry",
        json=telemetry_bad_col,
        headers={"X-Collector-Token": token_a},
    )
    assert res_bad_col.status_code == 403
    assert "Collector ID mismatch" in res_bad_col.json()["detail"]

    # 4. Cross-tenant listing: collector A tries to list tenant-B collectors -> 403 Forbidden
    res_list_bad = client.get(
        "/api/v1/collectors?tenant_id=tenant-B",
        headers={"X-Collector-Token": token_a},
    )
    assert res_list_bad.status_code == 403

def test_revoked_collector_rejection():
    client = get_client()

    # Register collector
    res = client.post(
        "/api/v1/collectors/register",
        json={"collector_id": "col-to-revoke", "tenant_id": "tenant-revoke"},
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    token = res.json()["token"]

    # Heartbeat works before revocation
    hb_payload = {"collector_id": "col-to-revoke", "tenant_id": "tenant-revoke"}
    res_hb1 = client.post(
        "/api/v1/collectors/heartbeat",
        json=hb_payload,
        headers={"X-Collector-Token": token},
    )
    assert res_hb1.status_code == 200

    # Revoke collector via admin endpoint
    res_revoke = client.post(
        "/api/v1/collectors/col-to-revoke/revoke",
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert res_revoke.status_code == 200
    assert res_revoke.json()["status"] == "revoked"

    # Heartbeat immediately rejected after revocation -> 401
    res_hb2 = client.post(
        "/api/v1/collectors/heartbeat",
        json=hb_payload,
        headers={"X-Collector-Token": token},
    )
    assert res_hb2.status_code == 401
    assert "revoked" in res_hb2.json()["detail"]

def test_legacy_auth_disabled_by_default(monkeypatch):
    client = get_client()
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", "legacy-token-test")
    # DATA_CAT_ENABLE_LEGACY_AUTH is NOT set -> default disabled

    res = client.get(
        "/api/v1/collectors?tenant_id=any-tenant",
        headers={"X-Collector-Token": "legacy-token-test"},
    )
    assert res.status_code == 401

def test_database_abstraction_driver_requirement(monkeypatch):
    # Set PostgreSQL DATABASE_URL without drivers installed
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost:5432/datacat_test")

    with pytest.raises(RuntimeError) as exc_info:
        database.get_connection()

    assert "DATABASE_URL specifies PostgreSQL" in str(exc_info.value)
    assert "neither 'psycopg' nor 'psycopg2' is installed" in str(exc_info.value)
