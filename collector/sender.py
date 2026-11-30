from datetime import datetime, timezone
import hashlib
import json
import logging
import time
from pathlib import Path
import httpx

from collector.outbox import (
    get_pending_events,
    mark_outbox_status,
    increment_retry_count,
    record_egress_audit,
)
from collector.privacy import get_decision_for_event

logger = logging.getLogger("collector-sender")

def send_heartbeat(
    collector_id: str,
    tenant_id: str,
    endpoint_url: str,
    token: str,
    client: httpx.Client | None = None,
) -> bool:
    """Sends a lightweight heartbeat request. Fails silently on network errors without raising."""
    headers = {
        "Content-Type": "application/json",
        "X-Collector-Token": token,
    }
    payload = {"collector_id": collector_id, "tenant_id": tenant_id}
    close_client = False
    if client is None:
        client = httpx.Client(timeout=3.0)
        close_client = True
    try:
        resp = client.post(endpoint_url, json=payload, headers=headers)
        return resp.status_code in (200, 204)
    except httpx.RequestError:
        return False
    finally:
        if close_client:
            client.close()

def send_payload(
    event_id: str,
    exact_payload_str: str,
    endpoint_url: str,
    token: str,
    client: httpx.Client | None = None,
    max_retries: int = 3,
    retry_delay: float = 0.05,
    max_delay: float = 5.0,
    db_path: Path | str | None = None,
) -> tuple[bool, int | None]:
    """
    Sends exact payload string with:
    - SHA-256 byte-level hash verification
    - Server delivery receipt matching
    - Exponential backoff retry on network drops and 5xx errors
    - Immediate rejection without infinite retries on permanent 4xx errors
    - Persistent egress audit recording
    """
    headers = {
        "Content-Type": "application/json",
        "X-Collector-Token": token,
    }

    # Generate SHA-256 hash directly from exact bytes to be transmitted
    payload_bytes = exact_payload_str.encode("utf-8")
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()

    close_client = False
    if client is None:
        client = httpx.Client(timeout=5.0)
        close_client = True

    delivered = False
    is_permanent_error = False
    status_code = None
    server_receipt_id = None
    received_sha256 = None

    try:
        for attempt in range(max_retries):
            # Exponential backoff on retries
            if attempt > 0:
                backoff = min(retry_delay * (2 ** (attempt - 1)), max_delay)
                time.sleep(backoff)

            try:
                # Transmit the exact byte sequence that was hashed
                response = client.post(endpoint_url, content=payload_bytes, headers=headers)
                status_code = response.status_code

                # Parse receipt data if returned
                try:
                    res_json = response.json()
                    server_receipt_id = res_json.get("server_receipt_id")
                    received_sha256 = res_json.get("received_sha256")
                except Exception:
                    res_json = {}

                # 201 Created (success) or 409 Conflict (idempotent duplicate)
                if status_code in (201, 409):
                    # Verify delivery receipt hash if returned by backend
                    if received_sha256 is not None:
                        if received_sha256 == payload_hash:
                            delivered = True
                            break
                        else:
                            # Cryptographic integrity failure
                            delivered = False
                            logger.error(
                                f"Egress verification failure for {event_id}: "
                                f"transmitted hash {payload_hash} != received hash {received_sha256}"
                            )
                            # Mismatched hash fails delivery
                            break
                    else:
                        # Fallback for legacy endpoints or mocks without received_sha256
                        delivered = True
                        break

                elif 400 <= status_code < 500:
                    # Client errors (401 Unauthorized, 422 Invalid Schema) are non-retryable
                    delivered = False
                    is_permanent_error = True
                    break

                elif 500 <= status_code < 600:
                    # Server errors (500, 502, 503) are temporary -> continue retry loop
                    delivered = False

            except httpx.RequestError as exc:
                # Temporary connection error or timeout -> continue retry loop
                logger.debug(f"Temporary network error on attempt {attempt + 1}/{max_retries}: {exc}")
                delivered = False

    finally:
        if close_client:
            client.close()

    now_iso = datetime.now(timezone.utc).isoformat()
    delivery_status = "delivered" if delivered else ("rejected" if is_permanent_error else "failed")

    # Fetch policy decision if recorded during Phase 2 privacy processing
    decision = get_decision_for_event(event_id)
    policy_version = decision.policy_version if decision else "1.0.0"
    rejected_fields = ",".join(decision.rejected_fields) if decision else ""
    scrubbed_fields = ",".join(decision.scrubbed_fields) if decision else ""

    # Record exact egress audit with SHA-256 hash, receipt, and policy metadata
    record_egress_audit(
        event_id=event_id,
        exact_payload=exact_payload_str,
        payload_hash=payload_hash,
        timestamp=now_iso,
        destination=endpoint_url,
        delivery_status=delivery_status,
        response_status=status_code,
        server_receipt_id=server_receipt_id,
        received_sha256=received_sha256,
        policy_version=policy_version,
        rejected_fields=rejected_fields,
        scrubbed_fields=scrubbed_fields,
        db_path=db_path,
    )

    if delivered:
        mark_outbox_status(event_id, "delivered", db_path=db_path)
    elif is_permanent_error:
        mark_outbox_status(event_id, "rejected", db_path=db_path)
    else:
        # Temporary failure (network drop or 5xx) remains in outbox for future flush
        increment_retry_count(event_id, db_path=db_path)
        mark_outbox_status(event_id, "failed", db_path=db_path)

    return delivered, status_code

def flush_outbox(
    endpoint_url: str,
    token: str,
    client: httpx.Client | None = None,
    db_path: Path | str | None = None,
) -> int:
    """Sends all pending and temporarily failed events from outbox, recording audits and tracking status."""
    pending = get_pending_events(db_path=db_path)
    delivered_count = 0
    for item in pending:
        success, _ = send_payload(
            event_id=item["event_id"],
            exact_payload_str=item["payload_json"],
            endpoint_url=endpoint_url,
            token=token,
            client=client,
            db_path=db_path,
        )
        if success:
            delivered_count += 1
    return delivered_count
