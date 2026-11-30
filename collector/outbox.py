import json
import sqlite3
from pathlib import Path
from typing import Any
from shared.schemas import OutboundTelemetryEvent

DEFAULT_OUTBOX_PATH = Path("data/collector_outbox.db")

def get_outbox_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    target_path = Path(db_path) if db_path else DEFAULT_OUTBOX_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    return conn

def init_outbox(db_path: Path | str | None = None) -> None:
    with get_outbox_connection(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS outbox_events (
                event_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                retry_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS egress_audit (
                event_id TEXT PRIMARY KEY,
                exact_payload TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                destination TEXT NOT NULL,
                delivery_status TEXT NOT NULL,
                response_status INTEGER,
                server_receipt_id TEXT,
                received_sha256 TEXT,
                policy_version TEXT DEFAULT '1.0.0',
                rejected_fields TEXT DEFAULT '',
                scrubbed_fields TEXT DEFAULT ''
            )
        """)

        # Safe non-destructive migration for existing tables
        cursor = conn.execute("PRAGMA table_info(egress_audit)")
        existing_cols = {row["name"] for row in cursor.fetchall()}

        migrations = [
            ("server_receipt_id", "ALTER TABLE egress_audit ADD COLUMN server_receipt_id TEXT"),
            ("received_sha256", "ALTER TABLE egress_audit ADD COLUMN received_sha256 TEXT"),
            ("policy_version", "ALTER TABLE egress_audit ADD COLUMN policy_version TEXT DEFAULT '1.0.0'"),
            ("rejected_fields", "ALTER TABLE egress_audit ADD COLUMN rejected_fields TEXT DEFAULT ''"),
            ("scrubbed_fields", "ALTER TABLE egress_audit ADD COLUMN scrubbed_fields TEXT DEFAULT ''"),
        ]
        for col_name, alter_sql in migrations:
            if col_name not in existing_cols:
                conn.execute(alter_sql)

        # Ensure retry_count exists in outbox_events
        cursor_out = conn.execute("PRAGMA table_info(outbox_events)")
        existing_out_cols = {row["name"] for row in cursor_out.fetchall()}
        if "retry_count" not in existing_out_cols:
            conn.execute("ALTER TABLE outbox_events ADD COLUMN retry_count INTEGER DEFAULT 0")

        conn.commit()

def queue_outbound_event(event: OutboundTelemetryEvent, db_path: Path | str | None = None) -> None:
    # Serialize strictly allow-listed event to JSON string
    payload_json = event.model_dump_json()
    with get_outbox_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO outbox_events (event_id, payload_json, status, retry_count)
            VALUES (?, ?, 'pending', 0)
            """,
            (event.event_id, payload_json),
        )
        conn.commit()

def record_egress_audit(
    event_id: str,
    exact_payload: str,
    payload_hash: str,
    timestamp: str,
    destination: str,
    delivery_status: str,
    response_status: int | None,
    server_receipt_id: str | None = None,
    received_sha256: str | None = None,
    policy_version: str | None = None,
    rejected_fields: str | None = None,
    scrubbed_fields: str | None = None,
    db_path: Path | str | None = None,
) -> None:
    with get_outbox_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO egress_audit (
                event_id, exact_payload, payload_hash, timestamp, destination, delivery_status, response_status,
                server_receipt_id, received_sha256, policy_version, rejected_fields, scrubbed_fields
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                exact_payload,
                payload_hash,
                timestamp,
                destination,
                delivery_status,
                response_status,
                server_receipt_id,
                received_sha256,
                policy_version or "1.0.0",
                rejected_fields or "",
                scrubbed_fields or "",
            ),
        )
        conn.commit()

def get_pending_events(limit: int = 50, db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Retrieves all pending or temporarily failed events in creation order."""
    with get_outbox_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT event_id, payload_json, retry_count FROM outbox_events
            WHERE status IN ('pending', 'failed')
            ORDER BY created_at ASC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]

def mark_outbox_status(event_id: str, status: str, db_path: Path | str | None = None) -> None:
    with get_outbox_connection(db_path) as conn:
        conn.execute(
            "UPDATE outbox_events SET status = ? WHERE event_id = ?",
            (status, event_id),
        )
        conn.commit()

def increment_retry_count(event_id: str, db_path: Path | str | None = None) -> int:
    """Increments retry_count for an event and returns updated count."""
    with get_outbox_connection(db_path) as conn:
        conn.execute(
            "UPDATE outbox_events SET retry_count = COALESCE(retry_count, 0) + 1 WHERE event_id = ?",
            (event_id,),
        )
        cursor = conn.execute(
            "SELECT retry_count FROM outbox_events WHERE event_id = ?",
            (event_id,),
        )
        row = cursor.fetchone()
        conn.commit()
        return row["retry_count"] if row else 0

def get_audit_record(event_id: str, db_path: Path | str | None = None) -> dict[str, Any] | None:
    with get_outbox_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT event_id, exact_payload, payload_hash, timestamp, destination, delivery_status, response_status,
                   server_receipt_id, received_sha256, policy_version, rejected_fields, scrubbed_fields
            FROM egress_audit WHERE event_id = ?
            """,
            (event_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def list_egress_audits(
    limit: int = 50,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Local-only method to inspect egress audit records without exposing to SaaS."""
    with get_outbox_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT event_id, payload_hash, timestamp, destination, delivery_status, response_status, exact_payload,
                   server_receipt_id, received_sha256, policy_version, rejected_fields, scrubbed_fields
            FROM egress_audit
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
