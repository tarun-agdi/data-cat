from pathlib import Path
import httpx
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend import database
from collector.agent import run_agent_cycle, handle_stop
import collector.agent as agent_module
from collector.outbox import init_outbox, get_pending_events, get_audit_record

TEST_TOKEN = "agent-test-token"
BACKEND_URL = "http://testserver/api/v1/telemetry"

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

def test_agent_cycle_collects_queues_and_flushes(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]
    client = TestClient(app, base_url="http://testserver")

    queued, delivered = run_agent_cycle(
        backend_url=BACKEND_URL,
        token=TEST_TOKEN,
        tenant_id="tenant-test",
        collector_id="collector-test",
        source_id="src-test",
        outbox_db=outbox_db,
        client=client,
    )

    assert queued == 5  # CPU, RAM, Disk, Net Sent, Net Recv
    assert delivered == 5
    assert len(get_pending_events(db_path=outbox_db)) == 0

def test_agent_cycle_survives_backend_outage(setup_test_env):
    outbox_db = setup_test_env["outbox_db"]

    def dead_transport_handler(request: httpx.Request):
        raise httpx.ConnectError("Connection refused by backend", request=request)

    offline_client = httpx.Client(transport=httpx.MockTransport(dead_transport_handler))

    # Agent cycle must NOT throw an unhandled exception when backend is down
    queued, delivered = run_agent_cycle(
        backend_url="http://offline-backend/api/v1/telemetry",
        token=TEST_TOKEN,
        outbox_db=outbox_db,
        client=offline_client,
    )

    assert queued == 5
    assert delivered == 0
    # Failed events remain preserved and retryable in outbox
    pending = get_pending_events(db_path=outbox_db)
    assert len(pending) == 5

def test_agent_shutdown_handler():
    agent_module.running = True
    handle_stop(None, None)
    assert agent_module.running is False
    agent_module.running = True  # reset
