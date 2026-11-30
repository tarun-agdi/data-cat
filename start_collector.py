import os
import sys
import time
import logging

# Ensure root directory is on PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from collector.agent import run_agent_cycle
from collector.outbox import init_outbox

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("data/collector_live.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("live-collector-daemon")

def main():
    logger.info("Starting DATA CAT Live Collector Daemon...")
    init_outbox()

    backend_url = os.environ.get("DATA_CAT_BACKEND_URL", "http://127.0.0.1:8000/api/v1/telemetry")
    heartbeat_url = os.environ.get("DATA_CAT_HEARTBEAT_URL", "http://127.0.0.1:8000/api/v1/collectors/heartbeat")
    token = os.environ.get("DATA_CAT_COLLECTOR_TOKEN", "dev-collector-token")
    tenant_id = os.environ.get("DATA_CAT_TENANT_ID", "tenant-001")
    collector_id = os.environ.get("DATA_CAT_COLLECTOR_ID", "collector-002")
    interval = float(os.environ.get("COLLECTOR_INTERVAL_SECONDS", "5.0"))

    logger.info(f"Configuration: collector={collector_id}, tenant={tenant_id}, interval={interval}s, backend={backend_url}")

    while True:
        try:
            queued, delivered = run_agent_cycle(
                backend_url=backend_url,
                token=token,
                tenant_id=tenant_id,
                collector_id=collector_id,
                source_id="src-host",
                heartbeat_url=heartbeat_url,
            )
            logger.info(f"Stream cycle: {queued} events queued, {delivered} delivered to SaaS.")
        except Exception as exc:
            logger.error(f"Collector cycle error: {exc}")

        time.sleep(interval)

if __name__ == "__main__":
    main()
