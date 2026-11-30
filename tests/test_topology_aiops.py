from datetime import datetime, timezone, timedelta
import hashlib
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from backend.topology import ServiceTopology

ADMIN_KEY = "topology-admin-key"
TEST_TOKEN_A = "token-tenant-a"
TEST_TOKEN_B = "token-tenant-b"
DASH_TOKEN_A = "dash-tenant-alpha"
DASH_TOKEN_B = "dash-tenant-beta"

@pytest.fixture(autouse=True)
def setup_topology_env(tmp_path, monkeypatch):
    test_db = tmp_path / "backend_topology.db"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", test_db)
    monkeypatch.setenv("DATA_CAT_ADMIN_KEY", ADMIN_KEY)
    # Enable legacy auth for baseline tests, but we'll register real collectors for topology tests
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(test_db)

    # Register 2 scoped collectors for tenant-A and tenant-B
    database.register_collector("col-tenant-a", "tenant-alpha", hashlib.sha256(TEST_TOKEN_A.encode()).hexdigest(), db_path=test_db)
    database.register_collector("col-tenant-b", "tenant-beta", hashlib.sha256(TEST_TOKEN_B.encode()).hexdigest(), db_path=test_db)

    # Register 2 scoped dashboard viewer tokens
    database.create_dashboard_token("dash-alpha", "tenant-alpha", hashlib.sha256(DASH_TOKEN_A.encode()).hexdigest(), "Dash Alpha", db_path=test_db)
    database.create_dashboard_token("dash-beta", "tenant-beta", hashlib.sha256(DASH_TOKEN_B.encode()).hexdigest(), "Dash Beta", db_path=test_db)

    return {"backend_db": test_db}

def get_client(token: str = TEST_TOKEN_A):
    client = TestClient(app, base_url="http://testserver")
    client.headers["X-Collector-Token"] = token
    return client

def test_graph_edge_definition_and_blast_radius():
    topo = ServiceTopology(tenant_id="test-tenant")
    # A -> B means A depends on B
    # Frontend -> API Gateway -> Database
    topo.add_dependency("web-frontend", "api-gateway")
    topo.add_dependency("api-gateway", "database")

    # Upstream of web-frontend: should be {api-gateway, database}
    upstream = topo.get_upstream_dependencies("web-frontend")
    assert upstream == {"api-gateway", "database"}

    # Blast radius of database (who depends on database): should be [api-gateway, web-frontend]
    blast_radius = topo.get_downstream_blast_radius("database")
    assert blast_radius == ["api-gateway", "web-frontend"]

    # Shortest path from web-frontend to database
    path = topo.get_shortest_path("web-frontend", "database")
    assert path == ["web-frontend", "api-gateway", "database"]

def test_cycle_safety():
    topo = ServiceTopology(tenant_id="test-cyclic")
    # Cyclic dependency: A -> B -> C -> A
    topo.add_dependency("service-A", "service-B")
    topo.add_dependency("service-B", "service-C")
    topo.add_dependency("service-C", "service-A")

    # Upstream and blast radius must terminate cleanly without infinite recursion
    upstream_a = topo.get_upstream_dependencies("service-A")
    assert upstream_a == {"service-A", "service-B", "service-C"}

    blast_radius_c = topo.get_downstream_blast_radius("service-C")
    assert sorted(blast_radius_c) == ["service-A", "service-B", "service-C"]

def test_tenant_isolation_in_topology_endpoints():
    client_a = get_client(TEST_TOKEN_A)
    client_b = get_client(TEST_TOKEN_B)

    dash_client_a = TestClient(app, base_url="http://testserver")
    dash_client_a.headers["Authorization"] = f"Bearer {DASH_TOKEN_A}"

    dash_client_b = TestClient(app, base_url="http://testserver")
    dash_client_b.headers["Authorization"] = f"Bearer {DASH_TOKEN_B}"

    # Tenant Alpha configures an edge: api-gateway -> postgres-db
    res = client_a.post(
        "/api/v1/topology",
        json={"service_id": "api-gateway", "depends_on_id": "postgres-db", "is_simulated": False},
    )
    assert res.status_code == 201
    assert res.json()["tenant_id"] == "tenant-alpha"

    # Collector token attempting to get topology is rejected with 403 Forbidden
    res_col = client_a.get("/api/v1/topology")
    assert res_col.status_code == 403
    assert "Collector tokens cannot access" in res_col.json()["detail"]

    # Dashboard viewer for Tenant Alpha gets their topology: shows the edge
    topo_a = dash_client_a.get("/api/v1/topology").json()
    assert "postgres-db" in topo_a["nodes"]
    assert "api-gateway" in topo_a["nodes"]
    assert len(topo_a["edges"]) == 1

    # Dashboard viewer for Tenant Beta gets their topology: completely empty, zero cross-tenant contamination!
    topo_b = dash_client_b.get("/api/v1/topology").json()
    assert topo_b["nodes"] == []
    assert topo_b["edges"] == []

    # Dashboard viewer for Tenant Alpha tries to query Tenant Beta's topology explicitly -> 403 Forbidden!
    res_cross = dash_client_a.get("/api/v1/topology?tenant_id=tenant-beta")
    assert res_cross.status_code == 403

def test_unknown_services_produce_no_fabricated_hypotheses():
    topo = ServiceTopology(tenant_id="empty-tenant")
    # No topology configured

    anomalies = [
        {"source_id": "unknown-service-1", "timestamp": "2026-11-21T02:00:00Z"},
        {"source_id": "unknown-service-2", "timestamp": "2026-11-21T02:00:10Z"},
    ]
    # Analysis must return None rather than fabricating an imaginary cause
    analysis = topo.analyze_incident_anomalies(anomalies)
    assert analysis is None

def test_upstream_anomaly_prior_to_downstream_identifies_likely_cause():
    topo = ServiceTopology(tenant_id="tenant-alpha")
    # Architecture: api-gateway depends on postgres-db
    topo.add_dependency("api-gateway", "postgres-db")

    # Scenario: postgres-db degrades at T=00:00, api-gateway degrades at T=00:15
    anomalies = [
        {
            "source_id": "postgres-db",
            "timestamp": "2026-11-21T03:00:00Z",
            "metric_name": "db_query_latency",
            "anomaly_info": {"z_score": 4.5, "severity": "critical", "deviation_reason": "Latency spike"},
        },
        {
            "source_id": "api-gateway",
            "timestamp": "2026-11-21T03:00:15Z",
            "metric_name": "http_5xx_rate",
            "anomaly_info": {"z_score": 3.0, "severity": "warning", "deviation_reason": "5xx error burst"},
        },
    ]

    analysis = topo.analyze_incident_anomalies(anomalies)
    assert analysis is not None
    assert analysis["has_dependent_relationship"] is True
    assert analysis["likely_upstream_cause"] == "postgres-db"
    assert "postgres-db" in analysis["hypothesis"]
    assert "not confirmed causation" in analysis["hypothesis"]

    # Verify mathematical evidence
    assert len(analysis["evidence"]) == 1
    evidence = analysis["evidence"][0]
    assert evidence["dependent_service"] == "api-gateway"
    assert evidence["dependency_path"] == "api-gateway -> postgres-db"
    assert evidence["time_lead_seconds"] == 15.0
    assert analysis["estimated_blast_radius"] == ["api-gateway"]
    assert 0.0 <= analysis["risk_score"] <= 1.0

def test_unrelated_services_do_not_produce_causal_hypothesis():
    topo = ServiceTopology(tenant_id="tenant-alpha")
    # Configured: api-gateway -> postgres-db, and payment-service -> stripe-gateway (independent)
    topo.add_dependency("api-gateway", "postgres-db")
    topo.add_dependency("payment-service", "stripe-gateway")

    # Anomalies happen on postgres-db and payment-service (unrelated)
    anomalies = [
        {"source_id": "postgres-db", "timestamp": "2026-11-21T03:00:00Z", "anomaly_info": {"z_score": 3.0}},
        {"source_id": "payment-service", "timestamp": "2026-11-21T03:00:05Z", "anomaly_info": {"z_score": 3.2}},
    ]

    analysis = topo.analyze_incident_anomalies(anomalies)
    assert analysis is not None
    assert analysis["has_dependent_relationship"] is False
    assert "No direct causal dependency detected" in analysis["hypothesis"]
