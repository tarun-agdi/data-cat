from datetime import datetime, timezone
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from shared.constants import HealthState, Severity, EventType
from shared.schemas import OutboundTelemetryEvent
from collector.outbox import init_outbox, get_pending_events
from collector.agent import run_agent_cycle
from collector.stream_adapter import (
    normalize_timestamp,
    derive_stream_health,
    parse_telemetry_record,
    parse_stream_data,
    parse_stream_file,
    ingest_stream_to_outbox,
)

TEST_TOKEN = "stream-test-token"
BACKEND_URL = "http://testserver/api/v1/telemetry"


@pytest.fixture(autouse=True)
def setup_test_dbs(tmp_path, monkeypatch):
    backend_db = tmp_path / "backend_telemetry.db"
    outbox_db = tmp_path / "collector_outbox.db"

    monkeypatch.setattr(database, "DEFAULT_DB_PATH", backend_db)
    monkeypatch.setenv("DATA_CAT_COLLECTOR_TOKEN", TEST_TOKEN)
    monkeypatch.setenv("DATA_CAT_ENABLE_LEGACY_AUTH", "true")

    database.init_db(backend_db)
    init_outbox(outbox_db)

    return {"backend_db": backend_db, "outbox_db": outbox_db}


def test_normalize_timestamp_formats():
    # 1. ISO string with Z
    dt_z = normalize_timestamp("2026-11-21T02:00:00Z")
    assert dt_z.tzinfo == timezone.utc
    assert dt_z.hour == 2

    # 2. ISO string with +05:30 offset -> normalized to UTC
    dt_offset = normalize_timestamp("2026-11-21T05:30:00+05:30")
    assert dt_offset.tzinfo == timezone.utc
    assert dt_offset.hour == 0  # 5:30 minus 5:30 = 0:00 UTC

    # 3. Seconds epoch
    dt_sec = normalize_timestamp(1700000000)
    assert dt_sec.tzinfo == timezone.utc

    # 4. Milliseconds epoch
    dt_ms = normalize_timestamp(1700000000000)
    assert dt_ms.tzinfo == timezone.utc
    assert dt_sec == dt_ms

    # 5. Naive datetime -> assumed UTC
    naive = datetime(2026, 11, 21, 10, 0, 0)
    dt_naive = normalize_timestamp(naive)
    assert dt_naive.tzinfo == timezone.utc
    assert dt_naive.hour == 10

    # 6. None -> returns current UTC
    dt_none = normalize_timestamp(None)
    assert dt_none.tzinfo == timezone.utc


def test_derive_stream_health():
    # Percentage metric derivations
    h, s = derive_stream_health("cpu_usage_percent", 95.0)
    assert h == HealthState.POOR
    assert s == Severity.CRITICAL

    h, s = derive_stream_health("memory_usage_percent", 78.0)
    assert h == HealthState.FAIR
    assert s == Severity.WARNING

    h, s = derive_stream_health("disk_usage_percent", 55.0)
    assert h == HealthState.GOOD
    assert s == Severity.INFORMATIONAL

    h, s = derive_stream_health("cpu_usage_percent", 30.0)
    assert h == HealthState.EXCELLENT
    assert s == Severity.INFORMATIONAL

    # Explicit override takes precedence
    h, s = derive_stream_health("api_latency_ms", 120.0, explicit_health="Fair", explicit_severity="warning")
    assert h == HealthState.FAIR
    assert s == Severity.WARNING


def test_parse_telemetry_record_valid():
    raw = {
        "name": "api_request_latency_ms",
        "value": 142.5,
        "timestamp": "2026-11-21T01:30:00Z",
        "event_type": "metric",
        "tenant_id": "tenant-002",
        "collector_id": "collector-002",
        "source_id": "api-gateway",
        "alert_summary": "P95 request latency spike",
        # Sensitive fields that must be stripped by allow-list
        "internal_ip": "10.0.1.42",
        "raw_headers": {"Authorization": "Bearer fake"},
    }

    event = parse_telemetry_record(raw)
    assert event is not None
    assert isinstance(event, OutboundTelemetryEvent)
    assert event.metric_name == "api_request_latency_ms"
    assert event.metric_value == 142.5
    assert event.tenant_id == "tenant-002"
    assert event.event_timestamp.tzinfo == timezone.utc
    assert not hasattr(event, "internal_ip")
    assert not hasattr(event, "raw_headers")


def test_parse_telemetry_record_rejects_secrets():
    # If alert_summary contains a raw password or API key, it must fail validation
    raw_with_secret = {
        "metric_name": "db_query_time_ms",
        "metric_value": 350.0,
        "alert_summary": "Slow query on users: password=supersecretpassword123",
    }
    event = parse_telemetry_record(raw_with_secret)
    # Record dropped safely
    assert event is None


def test_parse_stream_data_json_array_and_ndjson():
    # 1. JSON Array input
    json_array = json.dumps([
        {"name": "cpu_usage_percent", "value": 88.0, "timestamp": "2026-11-21T02:00:00Z"},
        {"name": "memory_usage_percent", "value": 65.0, "timestamp": "2026-11-21T02:00:00Z"},
        {"invalid_record": True},  # Missing metric_name and value
    ])
    events, dropped = parse_stream_data(json_array)
    assert len(events) == 2
    assert dropped == 1
    assert events[0].metric_name == "cpu_usage_percent"
    assert events[1].metric_name == "memory_usage_percent"

    # 2. NDJSON input (with an invalid JSON line)
    ndjson_data = "\n".join([
        json.dumps({"metric_name": "disk_read_ops", "metric_value": 1200.0}),
        "THIS_IS_CORRUPTED_JSON_LINE{{{",
        json.dumps({"metric_name": "disk_write_ops", "metric_value": 850.0}),
        "",  # blank line
    ])
    events, dropped = parse_stream_data(ndjson_data)
    assert len(events) == 2
    assert dropped == 1
    assert events[0].metric_name == "disk_read_ops"
    assert events[1].metric_name == "disk_write_ops"


def test_parse_stream_file(tmp_path):
    stream_file = tmp_path / "organizer_stream.jsonl"
    records = [
        {"metric_name": "network_packets_dropped", "metric_value": 15.0},
        {"metric_name": "http_5xx_error_rate", "metric_value": 4.2},
    ]
    stream_file.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")

    events, dropped = parse_stream_file(stream_file)
    assert len(events) == 2
    assert dropped == 0


def test_ingest_stream_to_outbox(setup_test_dbs):
    outbox_db = setup_test_dbs["outbox_db"]
    records = [
        {"metric_name": "app_latency", "metric_value": 55.4},
        {"metric_name": "app_error_rate", "metric_value": 1.2},
    ]

    queued, dropped = ingest_stream_to_outbox(records, outbox_db=outbox_db)
    assert queued == 2
    assert dropped == 0

    pending = get_pending_events(db_path=outbox_db)
    assert len(pending) == 2
    payloads = [json.loads(p["payload_json"]) for p in pending]
    metric_names = {p["metric_name"] for p in payloads}
    assert "app_latency" in metric_names
    assert "app_error_rate" in metric_names


def test_agent_pipeline_with_stream_source(setup_test_dbs, tmp_path):
    outbox_db = setup_test_dbs["outbox_db"]
    client = TestClient(app, base_url="http://testserver")

    # Create a stream file with 2 records
    stream_file = tmp_path / "stream_events.ndjson"
    stream_file.write_text(
        json.dumps({"metric_name": "custom_queue_depth", "metric_value": 420.0}) + "\n"
        + json.dumps({"metric_name": "custom_worker_idle", "metric_value": 2.0}) + "\n",
        encoding="utf-8",
    )

    # Run agent cycle with stream_source connected
    queued, delivered = run_agent_cycle(
        backend_url=BACKEND_URL,
        token=TEST_TOKEN,
        tenant_id="tenant-test",
        collector_id="collector-test",
        source_id="src-test",
        outbox_db=outbox_db,
        client=client,
        stream_source=stream_file,
    )

    # Expect: 5 psutil events + 2 stream events = 7 total queued & delivered
    assert queued == 7
    assert delivered == 7
    assert len(get_pending_events(db_path=outbox_db)) == 0
