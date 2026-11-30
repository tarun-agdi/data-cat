import logging
import os
import signal
import sys
import time
from pathlib import Path

from collector.collector import collect_raw_metrics, create_outbound_events
from collector.outbox import init_outbox, queue_outbound_event
from collector.sender import flush_outbox, send_heartbeat
from collector.stream_adapter import ingest_stream_to_outbox

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("collector-agent")

running = True

def handle_stop(signum, frame):
    global running
    logger.info("Shutdown signal received. Stopping collector agent...")
    running = False

def run_agent_cycle(
    backend_url: str,
    token: str,
    tenant_id: str = "tenant-001",
    collector_id: str = "collector-001",
    source_id: str = "src-host",
    heartbeat_url: str | None = None,
    outbox_db: Path | str | None = None,
    client=None,
    stream_source: str | Path | list | dict | None = None,
) -> tuple[int, int]:
    """Executes a single cycle: sends heartbeat, collects metrics, processes stream telemetry, and flushes outbox."""
    # 1. Heartbeat (independent of telemetry events)
    target_hb_url = heartbeat_url or backend_url.replace("/telemetry", "/collectors/heartbeat")
    try:
        hb_ok = send_heartbeat(
            collector_id=collector_id,
            tenant_id=tenant_id,
            endpoint_url=target_hb_url,
            token=token,
            client=client,
        )
        if not hb_ok:
            logger.warning(f"Heartbeat to {target_hb_url} unacknowledged (proceeding with metrics).")
    except Exception as e:
        logger.warning(f"Heartbeat attempt encountered error: {e}")

    # 2. Local Host Metric Collection & Queueing
    raw = collect_raw_metrics()
    events = create_outbound_events(
        raw_data=raw,
        tenant_id=tenant_id,
        collector_id=collector_id,
        source_id=source_id,
    )
    for evt in events:
        queue_outbound_event(evt, db_path=outbox_db)

    # 3. Stream Telemetry Ingestion (if provided)
    stream_queued = 0
    if stream_source:
        try:
            s_q, s_d = ingest_stream_to_outbox(
                source_data=stream_source,
                outbox_db=outbox_db,
                tenant_id=tenant_id,
                collector_id=collector_id,
                source_id=f"{source_id}-stream",
            )
            stream_queued = s_q
            if s_d > 0:
                logger.warning(f"Stream ingestion: {s_q} events queued, {s_d} malformed records dropped.")
        except Exception as exc:
            logger.warning(f"Error ingesting stream telemetry: {exc}")

    # 4. Outbox Flush
    delivered = flush_outbox(
        endpoint_url=backend_url,
        token=token,
        client=client,
        db_path=outbox_db,
    )
    return len(events) + stream_queued, delivered

def main():
    global running
    signal.signal(signal.SIGINT, handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_stop)

    backend_url = os.environ.get("DATA_CAT_BACKEND_URL", "http://127.0.0.1:8000/api/v1/telemetry")
    heartbeat_url = os.environ.get("DATA_CAT_HEARTBEAT_URL", backend_url.replace("/telemetry", "/collectors/heartbeat"))
    token = os.environ.get("DATA_CAT_COLLECTOR_TOKEN", "dev-collector-token")
    interval = float(os.environ.get("COLLECTOR_INTERVAL_SECONDS", "10.0"))
    tenant_id = os.environ.get("DATA_CAT_TENANT_ID", "tenant-001")
    collector_id = os.environ.get("DATA_CAT_COLLECTOR_ID", "collector-001")
    source_id = os.environ.get("DATA_CAT_SOURCE_ID", "src-host")
    stream_path = os.environ.get("DATA_CAT_STREAM_PATH")

    init_outbox()
    logger.info(f"DATA CAT Collector Agent started for '{collector_id}' (interval={interval}s, backend={backend_url})")
    if stream_path:
        logger.info(f"Stream telemetry source enabled: {stream_path}")

    while running:
        try:
            queued, delivered = run_agent_cycle(
                backend_url=backend_url,
                token=token,
                tenant_id=tenant_id,
                collector_id=collector_id,
                source_id=source_id,
                heartbeat_url=heartbeat_url,
                stream_source=stream_path,
            )
            logger.info(f"Cycle completed: {queued} events queued, {delivered} delivered to SaaS.")
        except Exception as e:
            logger.error(f"Error during agent cycle: {e}")

        # Sleep in small increments to react promptly to Ctrl+C
        sleep_elapsed = 0.0
        while running and sleep_elapsed < interval:
            time.sleep(min(0.2, interval - sleep_elapsed))
            sleep_elapsed += 0.2

    logger.info("Collector agent stopped cleanly.")

if __name__ == "__main__":
    main()
