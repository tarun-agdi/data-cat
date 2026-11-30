from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from backend.aiops import detect_anomaly, generate_recommendation
from shared.schemas import OutboundTelemetryEvent

TEST_TOKEN = "aiops-test-token"

@pytest.fixture(autouse=True)
def setup_test_dbs(tmp_path, monkeypatch):
    test_db = tmp_path / "test_aiops.db"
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

def test_detect_anomaly_insufficient_history_returns_false():
    history = [40.0, 42.0, 41.0]  # Only 3 samples (< 5 required)
    is_anomaly, info = detect_anomaly(95.0, history)
    assert is_anomaly is False
    assert info is None

def test_detect_anomaly_normal_values_not_flagged():
    history = [40.0, 42.0, 41.0, 43.0, 40.5, 41.5, 42.0]
    is_anomaly, info = detect_anomaly(42.5, history)
    assert is_anomaly is False
    assert info is None

def test_detect_anomaly_spike_flagged_with_statistical_evidence():
    history = [40.0, 41.0, 42.0, 40.5, 41.5, 40.8, 41.2]
    is_anomaly, info = detect_anomaly(95.0, history)
    assert is_anomaly is True
    assert info is not None
    assert info["observed_value"] == 95.0
    assert info["z_score"] > 2.5
    assert info["direction"] == "spike"
    assert "deviated" in info["deviation_reason"]

def test_detect_anomaly_cpu_drop():
    history = [70.0, 72.0, 71.0, 69.5, 71.5, 70.8]
    is_anomaly, info = detect_anomaly(5.0, history)
    assert is_anomaly is True
    assert info is not None
    assert info["observed_value"] == 5.0
    assert info["z_score"] < -2.5
    assert info["direction"] == "drop"

def test_detect_anomaly_network_drop():
    history = [50000.0, 52000.0, 51000.0, 49000.0, 50500.0]
    is_anomaly, info = detect_anomaly(0.0, history)
    assert is_anomaly is True
    assert info is not None
    assert info["observed_value"] == 0.0
    assert info["z_score"] < -2.5
    assert info["direction"] == "drop"

def test_zero_std_handling_spike_and_drop():
    history = [40.0, 40.0, 40.0, 40.0, 40.0]

    # Large spike (>= 15)
    is_spike, info_spike = detect_anomaly(70.0, history)
    assert is_spike is True
    assert info_spike["direction"] == "spike"

    # Large drop (>= 15)
    is_drop, info_drop = detect_anomaly(10.0, history)
    assert is_drop is True
    assert info_drop["direction"] == "drop"

    # Small fluctuation (< 15)
    is_norm, info_norm = detect_anomaly(43.0, history)
    assert is_norm is False
    assert info_norm is None

def test_recommendation_wording_drop_vs_spike():
    # 1. CPU spike
    spike_info = {
        "observed_value": 96.0,
        "baseline_mean": 41.0,
        "baseline_std": 0.8,
        "z_score": 68.75,
        "direction": "spike",
        "deviation_reason": "Observed value (96.0) spike deviated 68.8 standard deviations from baseline mean of 41.0",
    }
    rec_spike = generate_recommendation("cpu_usage_percent", spike_info)
    assert "Hypothesis: Elevated CPU load" in rec_spike["hypothesis"]
    assert "Inspect host process table" in rec_spike["suggested_action"]

    # 2. CPU drop
    drop_info = {
        "observed_value": 2.0,
        "baseline_mean": 70.0,
        "baseline_std": 1.2,
        "z_score": -56.6,
        "direction": "drop",
        "deviation_reason": "Observed value (2.0) drop deviated 56.6 standard deviations from baseline mean of 70.0",
    }
    rec_drop = generate_recommendation("cpu_usage_percent", drop_info)
    assert "Hypothesis: Sudden drop in CPU activity" in rec_drop["hypothesis"]
    assert "Check host process status" in rec_drop["suggested_action"]

    # 3. Network drop
    net_drop_info = {
        "observed_value": 0.0,
        "baseline_mean": 50000.0,
        "baseline_std": 1000.0,
        "z_score": -50.0,
        "direction": "drop",
        "deviation_reason": "Observed value (0.0) drop deviated 50.0 standard deviations from baseline mean of 50000.0",
    }
    rec_net_drop = generate_recommendation("network_bytes_sent", net_drop_info)
    assert "Hypothesis: Sudden cessation of outbound traffic" in rec_net_drop["hypothesis"]
    assert "Inspect local network interface status" in rec_net_drop["suggested_action"]

def test_incident_correlation_and_api_retrieval(client):
    now = datetime.now(timezone.utc)

    # 1. Ingest baseline stable points (7 events around 30%)
    for i in range(7):
        evt = {
            "event_id": f"evt-base-{i}",
            "tenant_id": "tenant-001",
            "collector_id": "col-01",
            "source_id": "srv-app",
            "event_timestamp": now.isoformat(),
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "cpu_usage_percent",
            "metric_value": 30.0 + (i % 2),
            "health_state": "Excellent",
            "alert_summary": f"Baseline check {i}",
        }
        res = client.post("/api/v1/telemetry", json=evt)
        assert res.status_code == 201

    # Verify no incidents created during normal baseline
    inc_res = client.get("/api/v1/incidents?tenant_id=tenant-001")
    assert inc_res.status_code == 200
    assert len(inc_res.json()["incidents"]) == 0

    # 2. Ingest first anomaly (CPU spike to 95%)
    cpu_spike = {
        "event_id": "evt-spike-cpu",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "srv-app",
        "event_timestamp": now.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 95.0,
        "health_state": "Poor",
        "alert_summary": "Sudden CPU surge",
    }
    res_spike1 = client.post("/api/v1/telemetry", json=cpu_spike)
    assert res_spike1.status_code == 201

    # Incident should now exist
    inc_res = client.get("/api/v1/incidents?tenant_id=tenant-001")
    incidents = inc_res.json()["incidents"]
    assert len(incidents) == 1
    inc_1 = incidents[0]
    assert len(inc_1["details"]["anomalies"]) == 1
    assert inc_1["details"]["recommendations"][0]["affected_metric"] == "cpu_usage_percent"

    # 3. Ingest memory baseline + memory spike within same window to test correlation
    for i in range(7):
        client.post("/api/v1/telemetry", json={
            "event_id": f"evt-mem-base-{i}",
            "tenant_id": "tenant-001",
            "collector_id": "col-01",
            "source_id": "srv-app",
            "event_timestamp": now.isoformat(),
            "event_type": "metric",
            "severity": "informational",
            "metric_name": "memory_usage_percent",
            "metric_value": 40.0 + (i % 2),
            "health_state": "Good",
            "alert_summary": f"Memory base {i}",
        })

    mem_spike = {
        "event_id": "evt-spike-mem",
        "tenant_id": "tenant-001",
        "collector_id": "col-01",
        "source_id": "srv-app",
        "event_timestamp": now.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "memory_usage_percent",
        "metric_value": 98.0,
        "health_state": "Poor",
        "alert_summary": "Memory saturation",
    }
    client.post("/api/v1/telemetry", json=mem_spike)

    # 4. Verify correlation into SINGLE incident
    inc_res_after = client.get("/api/v1/incidents?tenant_id=tenant-001")
    updated_incidents = inc_res_after.json()["incidents"]
    assert len(updated_incidents) == 1  # Grouped together!
    correlated_inc = updated_incidents[0]
    assert len(correlated_inc["details"]["anomalies"]) == 2
    assert len(correlated_inc["details"]["recommendations"]) == 2
    assert "Correlated Incident" in correlated_inc["title"]

def helper_seed_baseline(client, tenant_id: str, metric_name: str, base_value: float):
    t0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    for i in range(7):
        client.post("/api/v1/telemetry", json={
            "event_id": f"evt-seed-{tenant_id}-{metric_name}-{i}",
            "tenant_id": tenant_id,
            "collector_id": "col-seed",
            "source_id": "src-node",
            "event_timestamp": (t0 + timedelta(seconds=i * 10)).isoformat(),
            "event_type": "metric",
            "severity": "informational",
            "metric_name": metric_name,
            "metric_value": base_value + (i % 2),
            "health_state": "Excellent",
            "alert_summary": "Normal seed",
        })

def test_event_time_correlation_within_300s(client):
    helper_seed_baseline(client, "tenant-window-test", "cpu_usage_percent", 20.0)
    helper_seed_baseline(client, "tenant-window-test", "memory_usage_percent", 30.0)

    t1 = datetime(2026, 11, 20, 10, 5, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(seconds=120)  # 2 minutes later (within 300s)

    # Anomaly 1
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-anom-1",
        "tenant_id": "tenant-window-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t1.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 95.0,
        "health_state": "Poor",
        "alert_summary": "CPU spike",
    })

    # Anomaly 2
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-anom-2",
        "tenant_id": "tenant-window-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t2.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "memory_usage_percent",
        "metric_value": 92.0,
        "health_state": "Poor",
        "alert_summary": "RAM spike",
    })

    res = client.get("/api/v1/incidents?tenant_id=tenant-window-test")
    incidents = res.json()["incidents"]
    assert len(incidents) == 1
    assert len(incidents[0]["details"]["anomalies"]) == 2

def test_event_time_correlation_beyond_300s_not_correlated(client):
    helper_seed_baseline(client, "tenant-apart-test", "cpu_usage_percent", 20.0)

    t1 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(seconds=450)  # 7.5 minutes later (> 300s window)

    client.post("/api/v1/telemetry", json={
        "event_id": "evt-apart-1",
        "tenant_id": "tenant-apart-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t1.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 95.0,
        "health_state": "Poor",
        "alert_summary": "First CPU spike",
    })

    client.post("/api/v1/telemetry", json={
        "event_id": "evt-apart-2",
        "tenant_id": "tenant-apart-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t2.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 97.0,
        "health_state": "Poor",
        "alert_summary": "Second CPU spike far later",
    })

    res = client.get("/api/v1/incidents?tenant_id=tenant-apart-test")
    incidents = res.json()["incidents"]
    assert len(incidents) == 2  # Separated!

def test_out_of_order_event_arrival(client):
    helper_seed_baseline(client, "tenant-ooo-test", "cpu_usage_percent", 20.0)
    helper_seed_baseline(client, "tenant-ooo-test", "memory_usage_percent", 30.0)

    t_earlier = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    t_later = datetime(2026, 11, 20, 10, 2, 0, tzinfo=timezone.utc)

    # Ingest the LATER event first
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-ooo-later",
        "tenant_id": "tenant-ooo-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t_later.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "memory_usage_percent",
        "metric_value": 90.0,
        "health_state": "Poor",
        "alert_summary": "Arrived first, timestamp later",
    })

    # Ingest the EARLIER event second
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-ooo-earlier",
        "tenant_id": "tenant-ooo-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": t_earlier.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 95.0,
        "health_state": "Poor",
        "alert_summary": "Arrived second, timestamp earlier",
    })

    res = client.get("/api/v1/incidents?tenant_id=tenant-ooo-test")
    incidents = res.json()["incidents"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert len(inc["details"]["anomalies"]) == 2
    # Verify window bounds were adjusted correctly
    assert inc["started_at"] == t_earlier.isoformat()
    assert inc["last_seen_at"] == t_later.isoformat()

def test_different_utc_offsets_same_instant(client):
    helper_seed_baseline(client, "tenant-tz-test", "cpu_usage_percent", 20.0)
    helper_seed_baseline(client, "tenant-tz-test", "memory_usage_percent", 30.0)

    # Both timestamps represent 2026-11-20 12:00:00 UTC
    iso_utc = "2026-11-20T12:00:00Z"
    iso_ist = "2026-11-20T17:30:00+05:30"

    client.post("/api/v1/telemetry", json={
        "event_id": "evt-tz-1",
        "tenant_id": "tenant-tz-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": iso_utc,
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 94.0,
        "health_state": "Poor",
        "alert_summary": "UTC event",
    })

    client.post("/api/v1/telemetry", json={
        "event_id": "evt-tz-2",
        "tenant_id": "tenant-tz-test",
        "collector_id": "col-01",
        "source_id": "src-1",
        "event_timestamp": iso_ist,
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "memory_usage_percent",
        "metric_value": 91.0,
        "health_state": "Poor",
        "alert_summary": "IST offset event representing same instant",
    })

    res = client.get("/api/v1/incidents?tenant_id=tenant-tz-test")
    incidents = res.json()["incidents"]
    assert len(incidents) == 1
    assert len(incidents[0]["details"]["anomalies"]) == 2

def test_tenant_isolation_in_incident_correlation(client):
    helper_seed_baseline(client, "tenant-alpha", "cpu_usage_percent", 25.0)
    helper_seed_baseline(client, "tenant-beta", "cpu_usage_percent", 25.0)

    t = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)

    # Anomaly for tenant-alpha
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-alpha-spike",
        "tenant_id": "tenant-alpha",
        "collector_id": "col-a",
        "source_id": "src-a",
        "event_timestamp": t.isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 95.0,
        "health_state": "Poor",
        "alert_summary": "Alpha surge",
    })

    # Anomaly for tenant-beta at the exact same instant
    client.post("/api/v1/telemetry", json={
        "event_id": "evt-beta-spike",
        "tenant_id": "tenant-beta",
        "collector_id": "col-b",
        "source_id": "src-b",
        "event_timestamp": (t + timedelta(seconds=10)).isoformat(),
        "event_type": "metric",
        "severity": "critical",
        "metric_name": "cpu_usage_percent",
        "metric_value": 96.0,
        "health_state": "Poor",
        "alert_summary": "Beta surge",
    })

    res_alpha = client.get("/api/v1/incidents?tenant_id=tenant-alpha")
    incs_alpha = res_alpha.json()["incidents"]
    assert len(incs_alpha) == 1
    assert incs_alpha[0]["tenant_id"] == "tenant-alpha"
    assert len(incs_alpha[0]["details"]["anomalies"]) == 1

    res_beta = client.get("/api/v1/incidents?tenant_id=tenant-beta")
    incs_beta = res_beta.json()["incidents"]
    assert len(incs_beta) == 1
    assert incs_beta[0]["tenant_id"] == "tenant-beta"
    assert len(incs_beta[0]["details"]["anomalies"]) == 1
