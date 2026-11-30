from datetime import datetime, timezone, timedelta
import hashlib
import json
import secrets
import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.app import app
from backend import database
from collector.agent import run_agent_cycle
from collector.collector import collect_raw_metrics, create_outbound_events
from collector.outbox import (
    init_outbox,
    queue_outbound_event,
    get_pending_events,
    get_audit_record,
    list_egress_audits,
)
from collector.sender import send_payload, flush_outbox

TEST_TOKEN = "e2e-master-token"
BACKEND_URL = "http://testserver/api/v1/telemetry"
HB_URL = "http://testserver/api/v1/collectors/heartbeat"

@pytest.fixture(autouse=True)
def setup_e2e_environment(tmp_path, monkeypatch):
    backend_db = tmp_path / "backend_e2e.db"
    outbox_db = tmp_path / "collector_e2e_outbox.db"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", backend_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(backend_db)
    init_outbox(outbox_db)

    return {
        "backend_db": backend_db,
        "outbox_db": outbox_db,
    }

def get_client():
    client = TestClient(app, base_url="http://testserver")
    client.headers["X-Collector-Token"] = TEST_TOKEN
    return client

def test_full_end_to_end_data_flow(setup_e2e_environment):
    """Verifies: Local System -> Collector Agent -> Privacy Filtering -> Outbox -> Sender -> SaaS Backend -> AIOps."""
    outbox_db = setup_e2e_environment["outbox_db"]
    client = get_client()

    # 1. Run live agent cycle
    queued, delivered = run_agent_cycle(
        backend_url=BACKEND_URL,
        heartbeat_url=HB_URL,
        token=TEST_TOKEN,
        tenant_id="tenant-e2e",
        collector_id="collector-e2e-01",
        source_id="src-node-1",
        outbox_db=outbox_db,
        client=client,
    )

    assert queued == 5
    assert delivered == 5

    # 2. Verify backend telemetry persistence
    tel_res = client.get("/api/v1/telemetry?limit=50")
    assert tel_res.status_code == 200
    events = tel_res.json()["events"]
    assert len(events) == 5

    # 3. Verify privacy boundary: no raw local fields leaked to SaaS
    for evt in events:
        assert "raw_hostname" not in evt
        assert "raw_interfaces" not in evt
        assert evt["tenant_id"] == "tenant-e2e"

    # 4. Verify heartbeat registered collector as online
    col_res = client.get("/api/v1/collectors?tenant_id=tenant-e2e")
    assert col_res.status_code == 200
    cols = col_res.json()["collectors"]
    assert len(cols) == 1
    assert cols[0]["collector_id"] == "collector-e2e-01"
    assert cols[0]["status"] == "online"

    # 5. Verify SHA-256 exact byte match in local egress audit
    audits = list_egress_audits(db_path=outbox_db)
    assert len(audits) == 5
    for audit in audits:
        raw_bytes = audit["exact_payload"].encode("utf-8")
        assert audit["payload_hash"] == hashlib.sha256(raw_bytes).hexdigest()
        assert audit["delivery_status"] == "delivered"

def test_failure_and_recovery_scenarios(setup_e2e_environment):
    """Verifies: Backend outage buffering -> recovery -> 0 loss/duplicate -> 60s offline timeout -> restart online."""
    outbox_db = setup_e2e_environment["outbox_db"]
    backend_db = setup_e2e_environment["backend_db"]
    client = get_client()

    # Step A: Run collector while backend is offline
    def offline_handler(request: httpx.Request):
        raise httpx.ConnectError("SaaS backend offline (simulated outage)", request=request)

    offline_client = httpx.Client(transport=httpx.MockTransport(offline_handler))

    queued_during_outage, delivered_during_outage = run_agent_cycle(
        backend_url=BACKEND_URL,
        heartbeat_url=HB_URL,
        token=TEST_TOKEN,
        tenant_id="tenant-e2e",
        collector_id="collector-e2e-02",
        source_id="src-node-2",
        outbox_db=outbox_db,
        client=offline_client,
    )

    assert queued_during_outage == 5
    assert delivered_during_outage == 0

    # Confirm all 5 events are buffered in local outbox
    pending = get_pending_events(db_path=outbox_db)
    assert len(pending) == 5

    # Step B: Backend restarts / recovers -> flush outbox
    delivered_recovered = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert delivered_recovered == 5
    assert len(get_pending_events(db_path=outbox_db)) == 0

    # Step C: Replay duplicate flush -> 0 duplicates stored, safe 409 handling
    delivered_replay = flush_outbox(
        endpoint_url=BACKEND_URL,
        token=TEST_TOKEN,
        client=client,
        db_path=outbox_db,
    )
    assert delivered_replay == 0

    # Step D: Collector offline detection after 60 seconds
    past_time = datetime.now(timezone.utc) - timedelta(seconds=70)
    database.record_heartbeat("collector-e2e-02", "tenant-e2e", timestamp=past_time, db_path=backend_db)

    col_res_offline = client.get("/api/v1/collectors?tenant_id=tenant-e2e")
    assert col_res_offline.status_code == 200
    assert col_res_offline.json()["collectors"][0]["status"] == "offline"

    # Step E: Collector restarts and sends heartbeat -> immediately transitions to online
    client.post("/api/v1/collectors/heartbeat", json={"collector_id": "collector-e2e-02", "tenant_id": "tenant-e2e"})
    col_res_online = client.get("/api/v1/collectors?tenant_id=tenant-e2e")
    assert col_res_online.status_code == 200
    assert col_res_online.json()["collectors"][0]["status"] == "online"

def test_modern_e2e_pipeline_and_dashboard_sections(tmp_path, monkeypatch):
    """
    Complete Phase 6, Step 4 End-to-End Verification:
    Customer Metrics -> Collector Agent -> Privacy Engine -> SQLite Outbox -> Authenticated Sender ->
    FastAPI Central Backend -> SQLite DB -> Explainable AIOps -> WebSocket/REST -> 5 Dashboard Sections.
    """
    backend_db = tmp_path / "backend_modern_e2e.db"
    outbox_db = tmp_path / "collector_modern_outbox.db"
    admin_key = "admin-secret-e2e-verification"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", backend_db)
    monkeypatch.setenv("DATA_CAT_ADMIN_KEY", admin_key)
    monkeypatch.delenv("DATA_CAT_ENABLE_LEGACY_AUTH", raising=False)

    database.init_db(backend_db)
    init_outbox(outbox_db)

    client = TestClient(app, base_url="http://testserver")

    # 1. Topology Setup (Service Dependencies: frontend-svc -> auth-api -> postgres-db)
    database.add_service_dependency("tenant-alpha", "frontend-svc", "auth-api", db_path=backend_db)
    database.add_service_dependency("tenant-alpha", "auth-api", "postgres-db", db_path=backend_db)

    # 2. Provisioning: Register Collector and Issue Dashboard Viewer Token
    col_reg_res = client.post(
        "/api/v1/collectors/register",
        json={"collector_id": "col-alpha-01", "tenant_id": "tenant-alpha"},
        headers={"X-Admin-Key": admin_key},
    )
    assert col_reg_res.status_code == 201
    col_token = col_reg_res.json()["token"]

    dash_tok_res = client.post(
        "/api/v1/auth/dashboard-tokens",
        json={"tenant_id": "tenant-alpha", "name": "Alpha Viewer"},
        headers={"X-Admin-Key": admin_key},
    )
    assert dash_tok_res.status_code == 201
    dash_token = dash_tok_res.json()["token"]

    # 3. Collector Execution: Run agent cycle (metrics collection -> privacy engine -> outbox -> sender)
    collector_client = TestClient(app, base_url="http://testserver")
    collector_client.headers["X-Collector-Token"] = col_token

    queued, delivered = run_agent_cycle(
        backend_url=BACKEND_URL,
        heartbeat_url=HB_URL,
        token=col_token,
        tenant_id="tenant-alpha",
        collector_id="col-alpha-01",
        source_id="postgres-db",
        outbox_db=outbox_db,
        client=collector_client,
    )
    assert queued == 5
    assert delivered == 5

    # 4. Verify Local Egress Audit Integrity (hashes and receipts recorded on collector host)
    audits = list_egress_audits(db_path=outbox_db)
    assert len(audits) == 5
    for a in audits:
        assert a["payload_hash"] == hashlib.sha256(a["exact_payload"].encode("utf-8")).hexdigest()
        assert a["delivery_status"] == "delivered"
        assert a["server_receipt_id"].startswith("rcpt-")

    # 5. AIOps Anomaly and Incident Generation:
    # Seed baseline samples for postgres-db and auth-api, then inject cascading anomalies
    now = datetime.now(timezone.utc)
    for i in range(5):
        t_sample = (now - timedelta(seconds=60 * (6 - i))).isoformat()
        collector_client.post("/api/v1/telemetry", json={
            "event_id": f"evt-baseline-db-{i}",
            "tenant_id": "tenant-alpha",
            "collector_id": "col-alpha-01",
            "source_id": "postgres-db",
            "event_timestamp": t_sample,
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "db_query_latency",
            "metric_value": 10.0 + (i * 0.1),
            "health_state": "Good",
            "alert_summary": f"DB baseline {i}",
        })
        collector_client.post("/api/v1/telemetry", json={
            "event_id": f"evt-baseline-api-{i}",
            "tenant_id": "tenant-alpha",
            "collector_id": "col-alpha-01",
            "source_id": "auth-api",
            "event_timestamp": t_sample,
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "http_5xx_rate",
            "metric_value": 0.0,
            "health_state": "Good",
            "alert_summary": f"API baseline {i}",
        })

    # Step A: Inject upstream anomaly on postgres-db at T=0
    spike_db = {
        "event_id": "evt-spike-db-critical",
        "tenant_id": "tenant-alpha",
        "collector_id": "col-alpha-01",
        "source_id": "postgres-db",
        "event_timestamp": now.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "db_query_latency",
        "metric_value": 250.0,
        "health_state": "Poor",
        "alert_summary": "Query latency spike on core database instance",
    }
    assert collector_client.post("/api/v1/telemetry", json=spike_db).status_code == 201

    # Step B: Inject downstream anomaly on auth-api at T=15s (correlated causal cascade)
    spike_api = {
        "event_id": "evt-spike-api-cascade",
        "tenant_id": "tenant-alpha",
        "collector_id": "col-alpha-01",
        "source_id": "auth-api",
        "event_timestamp": (now + timedelta(seconds=15)).isoformat(),
        "event_type": "metric",
        "severity": "warning",
        "metric_name": "http_5xx_rate",
        "metric_value": 45.0,
        "health_state": "Fair",
        "alert_summary": "HTTP 5xx rate surge due to upstream DB timeouts",
    }
    assert collector_client.post("/api/v1/telemetry", json=spike_api).status_code == 201

    # 6. Real-Time WebSocket Transport & Ticket Security
    ticket_res = client.post(
        "/api/v1/auth/ws-ticket",
        headers={"Authorization": f"Bearer {dash_token}"},
    )
    assert ticket_res.status_code == 200
    ticket = ticket_res.json()["ticket"]
    assert ticket.startswith("dcat_wst_")
    assert ticket_res.json()["expires_in"] == 30

    # Connect WebSocket and receive broadcasted event
    with client.websocket_connect(f"/ws/telemetry?ticket={ticket}") as ws:
        # Ingest another event to trigger real-time tenant broadcast
        live_evt = {
            "event_id": "evt-live-broadcast",
            "tenant_id": "tenant-alpha",
            "collector_id": "col-alpha-01",
            "source_id": "postgres-db",
            "event_timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "memory_usage_percent",
            "metric_value": 55.0,
            "health_state": "Good",
            "alert_summary": "Live memory check",
        }
        collector_client.post("/api/v1/telemetry", json=live_evt)
        msg = ws.receive_json()
        assert msg["type"] == "telemetry"
        assert msg["event"]["event_id"] == "evt-live-broadcast"

    # Single-use enforcement: re-using the exact same ticket MUST fail
    with pytest.raises(WebSocketDisconnect) as ws_err:
        with client.websocket_connect(f"/ws/telemetry?ticket={ticket}"):
            pass
    assert ws_err.value.code == 1008

    # 7. Dashboard Sections Data Fetching (Viewer Bearer Token)
    viewer_headers = {"Authorization": f"Bearer {dash_token}"}

    # Section 1: Overview Telemetry
    tel_resp = client.get("/api/v1/telemetry?limit=50", headers=viewer_headers)
    assert tel_resp.status_code == 200
    events = tel_resp.json()["events"]
    assert len(events) >= 12
    metric_names = {e["metric_name"] for e in events}
    assert "cpu_usage_percent" in metric_names
    assert "memory_usage_percent" in metric_names

    # Section 2: Incidents & AIOps
    inc_resp = client.get("/api/v1/incidents", headers=viewer_headers)
    assert inc_resp.status_code == 200
    incidents = inc_resp.json()["incidents"]
    assert len(incidents) >= 1
    crit_inc = incidents[0]
    assert crit_inc["severity"] in ["critical", "warning"]
    topo_analysis = crit_inc["details"]["topology_analysis"]
    assert topo_analysis is not None
    assert topo_analysis["has_dependent_relationship"] is True
    assert topo_analysis["likely_upstream_cause"] == "postgres-db"
    assert "auth-api" in topo_analysis["estimated_blast_radius"]
    assert topo_analysis["risk_score"] > 0

    # Section 3: Collector Fleet
    col_resp = client.get("/api/v1/collectors", headers=viewer_headers)
    assert col_resp.status_code == 200
    fleet = col_resp.json()["collectors"]
    assert len(fleet) == 1
    assert fleet[0]["collector_id"] == "col-alpha-01"
    assert fleet[0]["status"] == "online"

    # Section 4: Privacy Center
    for e in events:
        assert "raw_hostname" not in e
        assert "raw_interfaces" not in e
        assert e["tenant_id"] == "tenant-alpha"

    # Section 5: Service Dependency Map
    topo_resp = client.get("/api/v1/topology", headers=viewer_headers)
    assert topo_resp.status_code == 200
    topo = topo_resp.json()
    assert set(topo["nodes"]) == {"frontend-svc", "auth-api", "postgres-db"}
    assert len(topo["edges"]) == 2

    # 8. Security Boundaries & Cross-Tenant Isolation
    # Collector cannot read tenant-wide telemetry or topology
    assert client.get("/api/v1/telemetry", headers={"X-Collector-Token": col_token}).status_code == 403
    assert client.get("/api/v1/topology", headers={"X-Collector-Token": col_token}).status_code == 403

    # Collector receives only its own record from collectors endpoint
    single_col = client.get("/api/v1/collectors", headers={"X-Collector-Token": col_token}).json()["collectors"]
    assert len(single_col) == 1
    assert single_col[0]["collector_id"] == "col-alpha-01"

    # Viewer token cannot write telemetry or heartbeats
    assert client.post("/api/v1/telemetry", json=spike_db, headers=viewer_headers).status_code == 403
    assert client.post("/api/v1/collectors/heartbeat", json={"collector_id": "col-alpha-01", "tenant_id": "tenant-alpha"}, headers=viewer_headers).status_code == 403

    # Cross-tenant query forbidden
    assert client.get("/api/v1/telemetry?tenant_id=tenant-beta", headers=viewer_headers).status_code == 403
    assert client.get("/api/v1/topology?tenant_id=tenant-beta", headers=viewer_headers).status_code == 403
