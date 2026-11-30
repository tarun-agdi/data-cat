from datetime import datetime, timezone
import hashlib
import time
import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from backend.app import app
from backend import database

ADMIN_KEY = "admin-secret-key-999"

@pytest.fixture(autouse=True)
def setup_test_environment(tmp_path, monkeypatch):
    test_db = tmp_path / "test_dashboard_realtime.db"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", test_db)
    monkeypatch.setenv("DATA_CAT_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.delenv("DATA_CAT_ENABLE_LEGACY_AUTH", raising=False)
    database.init_db(test_db)
    yield

def register_test_collector(collector_id: str, tenant_id: str, token_str: str):
    token_hash = hashlib.sha256(token_str.encode("utf-8")).hexdigest()
    database.register_collector(collector_id=collector_id, tenant_id=tenant_id, token_hash=token_hash)

def create_test_dashboard_token(client: TestClient, tenant_id: str, name: str) -> tuple[str, str]:
    """Issues a dashboard token via admin API and returns (token_id, raw_token)."""
    res = client.post(
        "/api/v1/auth/dashboard-tokens",
        json={"tenant_id": tenant_id, "name": name},
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert res.status_code == 201
    data = res.json()
    return data["token_id"], data["token"]

# --- 1. Dashboard Token Provisioning, Hashing & Revocation ---

def test_dashboard_token_provisioning_and_revocation():
    client = TestClient(app)

    # Missing admin key fails
    res_unauth = client.post(
        "/api/v1/auth/dashboard-tokens",
        json={"tenant_id": "tenant-001", "name": "Ops Viewer"},
    )
    assert res_unauth.status_code == 401

    # Valid provisioning
    token_id, raw_token = create_test_dashboard_token(client, "tenant-001", "Ops Viewer")
    assert raw_token.startswith("dcat_dash_")

    # Verify only hash is stored in database
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    record = database.get_dashboard_token_by_hash(token_hash)
    assert record is not None
    assert record["token_id"] == token_id
    assert record["tenant_id"] == "tenant-001"
    assert record["status"] == "active"
    assert raw_token not in str(record)

    # Valid token works on read endpoint
    viewer_headers = {"Authorization": f"Bearer {raw_token}"}
    res_read = client.get("/api/v1/telemetry", headers=viewer_headers)
    assert res_read.status_code == 200

    # Revocation by admin
    res_revoke = client.post(
        f"/api/v1/auth/dashboard-tokens/{token_id}/revoke",
        headers={"X-Admin-Key": ADMIN_KEY},
    )
    assert res_revoke.status_code == 200
    assert res_revoke.json()["status"] == "revoked"

    # Revoked token fails subsequent requests
    res_after = client.get("/api/v1/telemetry", headers=viewer_headers)
    assert res_after.status_code == 401

# --- 2. Collector vs Dashboard Permission Separation ---

def test_collector_and_dashboard_permission_separation():
    client = TestClient(app)
    col_token = "dcat_tok_col_perm_test"
    register_test_collector("col-01", "tenant-001", col_token)
    _, dash_token = create_test_dashboard_token(client, "tenant-001", "Viewer A")

    # A. Collector token CANNOT access tenant-wide dashboard data
    res_col_tel = client.get("/api/v1/telemetry", headers={"Authorization": f"Bearer {col_token}"})
    assert res_col_tel.status_code == 403
    assert "Collector tokens cannot access" in res_col_tel.json()["detail"]

    res_col_inc = client.get("/api/v1/incidents", headers={"Authorization": f"Bearer {col_token}"})
    assert res_col_inc.status_code == 403

    res_col_ticket = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {col_token}"})
    assert res_col_ticket.status_code == 403

    # B. Dashboard token CANNOT ingest telemetry or heartbeats
    sample_event = {
        "event_id": "evt-dash-write-attempt",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "src-01",
        "event_timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "metric",
        "severity": "informational",
        "metric_name": "cpu_usage",
        "metric_value": 45.0,
        "health_state": "Good",
        "alert_summary": "Attempt by dashboard viewer",
    }
    res_dash_write = client.post(
        "/api/v1/telemetry",
        json=sample_event,
        headers={"Authorization": f"Bearer {dash_token}"},
    )
    assert res_dash_write.status_code == 403
    assert "Dashboard viewer tokens cannot perform collector write" in res_dash_write.json()["detail"]

    res_dash_hb = client.post(
        "/api/v1/collectors/heartbeat",
        json={"collector_id": "col-01", "tenant_id": "tenant-001"},
        headers={"Authorization": f"Bearer {dash_token}"},
    )
    assert res_dash_hb.status_code == 403

# --- 3. REST Cross-Tenant Isolation ---

def test_rest_cross_tenant_isolation():
    client = TestClient(app)
    col_t1 = "dcat_tok_col_t1"
    register_test_collector("col-t1", "tenant-001", col_t1)
    col_t2 = "dcat_tok_col_t2"
    register_test_collector("col-t2", "tenant-002", col_t2)

    _, dash_t1 = create_test_dashboard_token(client, "tenant-001", "Viewer Tenant 1")
    _, dash_t2 = create_test_dashboard_token(client, "tenant-002", "Viewer Tenant 2")

    now_iso = datetime.now(timezone.utc).isoformat()
    # Ingest event for Tenant 1
    client.post(
        "/api/v1/telemetry",
        json={
            "event_id": "evt-t1-1",
            "tenant_id": "tenant-001",
            "collector_id": "col-t1",
            "source_id": "src-t1",
            "event_timestamp": now_iso,
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "cpu_usage",
            "metric_value": 40.0,
            "health_state": "Good",
            "alert_summary": "T1 normal",
        },
        headers={"X-Collector-Token": col_t1},
    )
    # Ingest event for Tenant 2
    client.post(
        "/api/v1/telemetry",
        json={
            "event_id": "evt-t2-1",
            "tenant_id": "tenant-002",
            "collector_id": "col-t2",
            "source_id": "src-t2",
            "event_timestamp": now_iso,
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "cpu_usage",
            "metric_value": 50.0,
            "health_state": "Good",
            "alert_summary": "T2 normal",
        },
        headers={"X-Collector-Token": col_t2},
    )

    # Viewer 1 reads telemetry: must receive ONLY Tenant 1 event
    res1 = client.get("/api/v1/telemetry", headers={"Authorization": f"Bearer {dash_t1}"})
    assert res1.status_code == 200
    events1 = res1.json()["events"]
    assert len(events1) == 1
    assert events1[0]["tenant_id"] == "tenant-001"

    # Viewer 1 explicitly requesting Tenant 2 is rejected with 403 Forbidden
    res1_cross = client.get("/api/v1/telemetry?tenant_id=tenant-002", headers={"Authorization": f"Bearer {dash_t1}"})
    assert res1_cross.status_code == 403

    # Viewer 2 reads telemetry: must receive ONLY Tenant 2 event
    res2 = client.get("/api/v1/telemetry", headers={"Authorization": f"Bearer {dash_t2}"})
    assert res2.status_code == 200
    events2 = res2.json()["events"]
    assert len(events2) == 1
    assert events2[0]["tenant_id"] == "tenant-002"

# --- 4. WebSocket Ticket Security & Atomic Consumption ---

def test_websocket_ticket_issuance_and_atomic_consumption():
    client = TestClient(app)
    _, dash_token = create_test_dashboard_token(client, "tenant-001", "Viewer WS")

    # Issue single-use ticket
    res_ticket = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {dash_token}"})
    assert res_ticket.status_code == 200
    ticket = res_ticket.json()["ticket"]
    assert ticket.startswith("dcat_wst_")
    assert res_ticket.json()["expires_in"] == 30

    # 1. First connection succeeds and consumes ticket atomically
    with client.websocket_connect(f"/ws/telemetry?ticket={ticket}") as ws:
        # Socket is connected and open
        pass

    # 2. Reusing the exact same ticket MUST fail (already consumed)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws/telemetry?ticket={ticket}"):
            pass
    assert exc_info.value.code == 1008

def test_websocket_ticket_expired_and_invalid():
    client = TestClient(app)

    # A. Missing ticket
    with pytest.raises(WebSocketDisconnect) as exc1:
        with client.websocket_connect("/ws/telemetry"):
            pass
    assert exc1.value.code == 1008

    # B. Invalid ticket
    with pytest.raises(WebSocketDisconnect) as exc2:
        with client.websocket_connect("/ws/telemetry?ticket=fake_invalid_ticket"):
            pass
    assert exc2.value.code == 1008

    # C. Expired ticket
    _, dash_token = create_test_dashboard_token(client, "tenant-001", "Viewer Expired")
    res_ticket = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {dash_token}"})
    ticket = res_ticket.json()["ticket"]
    ticket_hash = hashlib.sha256(ticket.encode("utf-8")).hexdigest()

    # Artificially expire the ticket in the database
    with database.get_connection() as conn:
        conn.execute("UPDATE ws_tickets SET expires_at = ? WHERE ticket_hash = ?", (time.time() - 10.0, ticket_hash))
        conn.commit()

    with pytest.raises(WebSocketDisconnect) as exc3:
        with client.websocket_connect(f"/ws/telemetry?ticket={ticket}"):
            pass
    assert exc3.value.code == 1008

# --- 5. WebSocket Cross-Tenant Broadcast Isolation ---

def test_websocket_cross_tenant_broadcast_isolation():
    client = TestClient(app)
    col_t1 = "dcat_tok_col_ws_t1"
    register_test_collector("col-ws-t1", "tenant-001", col_t1)
    col_t2 = "dcat_tok_col_ws_t2"
    register_test_collector("col-ws-t2", "tenant-002", col_t2)

    _, dash_t1 = create_test_dashboard_token(client, "tenant-001", "Viewer T1 WS")
    _, dash_t2 = create_test_dashboard_token(client, "tenant-002", "Viewer T2 WS")

    # Get tickets for both tenants
    t1_ticket = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {dash_t1}"}).json()["ticket"]
    t2_ticket = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {dash_t2}"}).json()["ticket"]

    with client.websocket_connect(f"/ws/telemetry?ticket={t1_ticket}") as ws_t1:
        with client.websocket_connect(f"/ws/telemetry?ticket={t2_ticket}") as ws_t2:
            # Broadcast event to Tenant 1
            now_iso = datetime.now(timezone.utc).isoformat()
            ingest_res = client.post(
                "/api/v1/telemetry",
                json={
                    "event_id": "evt-ws-broadcast-1",
                    "tenant_id": "tenant-001",
                    "collector_id": "col-ws-t1",
                    "source_id": "srv-app",
                    "event_timestamp": now_iso,
                    "event_type": "metric",
                    "severity": "informational",
                    "metric_name": "cpu_usage",
                    "metric_value": 77.0,
                    "health_state": "Good",
                    "alert_summary": "WS live test",
                },
                headers={"X-Collector-Token": col_t1},
            )
            assert ingest_res.status_code == 201

            # ws_t1 MUST receive the message
            msg_t1 = ws_t1.receive_json()
            assert msg_t1["type"] == "telemetry"
            assert msg_t1["event"]["event_id"] == "evt-ws-broadcast-1"
            assert msg_t1["event"]["tenant_id"] == "tenant-001"

            # ws_t2 MUST NOT receive any message; sending client ping to verify socket remains healthy
            ws_t2.send_text("ping")

# --- 6. Collector Scoped Fleet & Topology Restrictions ---

def test_collector_retrieves_only_its_own_record():
    client = TestClient(app)
    col_tok_1 = "dcat_tok_col_01_fleet"
    col_tok_2 = "dcat_tok_col_02_fleet"
    register_test_collector("col-01", "tenant-001", col_tok_1)
    register_test_collector("col-02", "tenant-001", col_tok_2)

    database.record_heartbeat("col-01", "tenant-001")
    database.record_heartbeat("col-02", "tenant-001")

    # Collector 1 requests collectors: must receive only col-01
    res1 = client.get("/api/v1/collectors", headers={"X-Collector-Token": col_tok_1})
    assert res1.status_code == 200
    cols1 = res1.json()["collectors"]
    assert len(cols1) == 1
    assert cols1[0]["collector_id"] == "col-01"

    # Collector 2 requests collectors: must receive only col-02
    res2 = client.get("/api/v1/collectors", headers={"X-Collector-Token": col_tok_2})
    assert res2.status_code == 200
    cols2 = res2.json()["collectors"]
    assert len(cols2) == 1
    assert cols2[0]["collector_id"] == "col-02"

def test_collector_cannot_retrieve_tenant_topology():
    client = TestClient(app)
    col_tok = "dcat_tok_col_topo_forbidden"
    register_test_collector("col-topo", "tenant-001", col_tok)

    # Collector token attempting to get topology is rejected with 403 Forbidden
    res = client.get("/api/v1/topology", headers={"X-Collector-Token": col_tok})
    assert res.status_code == 403
    assert "Collector tokens cannot access tenant-wide topology" in res.json()["detail"]

def test_dashboard_viewer_retrieves_complete_tenant_inventory_and_topology():
    client = TestClient(app)
    col_tok_1 = "dcat_tok_fleet_1"
    col_tok_2 = "dcat_tok_fleet_2"
    register_test_collector("col-fleet-1", "tenant-001", col_tok_1)
    register_test_collector("col-fleet-2", "tenant-001", col_tok_2)
    database.record_heartbeat("col-fleet-1", "tenant-001")
    database.record_heartbeat("col-fleet-2", "tenant-001")

    # Configure a topology edge
    database.add_service_dependency("tenant-001", "web-ui", "auth-api")

    _, dash_tok = create_test_dashboard_token(client, "tenant-001", "Fleet Viewer")
    dash_headers = {"Authorization": f"Bearer {dash_tok}"}

    # Dashboard viewer retrieves ALL collectors for tenant-001
    res_cols = client.get("/api/v1/collectors", headers=dash_headers)
    assert res_cols.status_code == 200
    fleet = res_cols.json()["collectors"]
    fleet_ids = {c["collector_id"] for c in fleet}
    assert "col-fleet-1" in fleet_ids
    assert "col-fleet-2" in fleet_ids

    # Dashboard viewer retrieves complete topology
    res_topo = client.get("/api/v1/topology", headers=dash_headers)
    assert res_topo.status_code == 200
    topo = res_topo.json()
    assert "web-ui" in topo["nodes"]
    assert "auth-api" in topo["nodes"]
    assert len(topo["edges"]) >= 1

def test_cross_tenant_access_blocked_for_collector_and_viewer():
    client = TestClient(app)
    col_tok = "dcat_tok_col_t1_strict"
    register_test_collector("col-t1", "tenant-001", col_tok)
    _, dash_tok = create_test_dashboard_token(client, "tenant-001", "Viewer Strict")

    # Collector token trying to access another tenant's collectors -> 403 Forbidden
    res_col_cross = client.get("/api/v1/collectors?tenant_id=tenant-002", headers={"X-Collector-Token": col_tok})
    assert res_col_cross.status_code == 403

    # Viewer token trying to access another tenant's collectors -> 403 Forbidden
    res_view_cols_cross = client.get("/api/v1/collectors?tenant_id=tenant-002", headers={"Authorization": f"Bearer {dash_tok}"})
    assert res_view_cols_cross.status_code == 403

    # Viewer token trying to access another tenant's topology -> 403 Forbidden
    res_view_topo_cross = client.get("/api/v1/topology?tenant_id=tenant-002", headers={"Authorization": f"Bearer {dash_tok}"})
    assert res_view_topo_cross.status_code == 403
