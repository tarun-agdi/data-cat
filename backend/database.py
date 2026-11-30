from datetime import datetime, timezone
import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from shared.schemas import OutboundTelemetryEvent

DEFAULT_DB_PATH = Path("data/telemetry.db")

def normalize_to_utc(dt_val: datetime | str) -> datetime:
    """Parses any supported ISO-8601 string or datetime into a timezone-aware UTC datetime."""
    if isinstance(dt_val, str):
        iso_str = dt_val.replace("Z", "+00:00") if dt_val.endswith("Z") else dt_val
        dt = datetime.fromisoformat(iso_str)
    else:
        dt = dt_val
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def get_connection(db_path: Path | str | None = None):
    """
    Returns a database connection.
    Supports PostgreSQL if DATABASE_URL is configured (requires psycopg or psycopg2).
    Defaults to SQLite for local development and test isolation.
    """
    db_url = os.environ.get("DATABASE_URL")
    if db_url and (db_url.startswith("postgresql://") or db_url.startswith("postgres://")):
        try:
            import psycopg
            from psycopg.rows import dict_row
            return psycopg.connect(db_url, row_factory=dict_row)
        except ImportError:
            try:
                import psycopg2
                import psycopg2.extras
                return psycopg2.connect(db_url, cursor_factory=psycopg2.extras.DictCursor)
            except ImportError:
                raise RuntimeError(
                    "DATABASE_URL specifies PostgreSQL, but neither 'psycopg' nor 'psycopg2' is installed. "
                    "Install the PostgreSQL driver via 'pip install psycopg[binary]' or unset DATABASE_URL to use SQLite."
                )

    target_path = Path(db_path) if db_path else DEFAULT_DB_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    return conn

def init_db(db_path: Path | str | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS telemetry_events (
                event_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                collector_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                event_timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                metric_value REAL NOT NULL,
                health_state TEXT NOT NULL,
                alert_summary TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                started_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS collectors (
                collector_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'online'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS registered_collectors (
                collector_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS service_dependencies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                service_id TEXT NOT NULL,
                depends_on_id TEXT NOT NULL,
                is_simulated INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(tenant_id, service_id, depends_on_id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS dashboard_tokens (
                token_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ws_tickets (
                ticket_hash TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER DEFAULT 0
            )
        """)
        conn.commit()

def register_collector(
    collector_id: str,
    tenant_id: str,
    token_hash: str,
    db_path: Path | str | None = None,
) -> bool:
    """Registers a new collector with its scoped tenant and SHA-256 token hash. Returns False if already exists."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO registered_collectors (collector_id, tenant_id, token_hash, status, created_at)
                VALUES (?, ?, ?, 'active', ?)
                """,
                (collector_id, tenant_id, token_hash, now_iso),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def get_registered_collector_by_hash(
    token_hash: str,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Look up a registered collector by its SHA-256 token hash."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT collector_id, tenant_id, token_hash, status, created_at, revoked_at
            FROM registered_collectors WHERE token_hash = ?
            """,
            (token_hash,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def get_registered_collector_by_id(
    collector_id: str,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Look up a registered collector by collector_id."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT collector_id, tenant_id, token_hash, status, created_at, revoked_at
            FROM registered_collectors WHERE collector_id = ?
            """,
            (collector_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def revoke_collector(
    collector_id: str,
    db_path: Path | str | None = None,
) -> bool:
    """Revokes a collector's credentials. Returns True if updated."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE registered_collectors
            SET status = 'revoked', revoked_at = ?
            WHERE collector_id = ? AND status = 'active'
            """,
            (now_iso, collector_id),
        )
        conn.commit()
        return cursor.rowcount > 0

def create_dashboard_token(
    token_id: str,
    tenant_id: str,
    token_hash: str,
    name: str,
    db_path: Path | str | None = None,
) -> bool:
    """Stores a new dashboard viewer token hash scoped to a tenant."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO dashboard_tokens (token_id, tenant_id, token_hash, name, status, created_at)
                VALUES (?, ?, ?, ?, 'active', ?)
                """,
                (token_id, tenant_id, token_hash, name, now_iso),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def get_dashboard_token_by_hash(
    token_hash: str,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Looks up a dashboard token by its SHA-256 hash."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT token_id, tenant_id, token_hash, name, status, created_at, revoked_at
            FROM dashboard_tokens WHERE token_hash = ?
            """,
            (token_hash,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def get_dashboard_token_by_id(
    token_id: str,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Looks up a dashboard token by token_id."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT token_id, tenant_id, token_hash, name, status, created_at, revoked_at
            FROM dashboard_tokens WHERE token_id = ?
            """,
            (token_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None

def revoke_dashboard_token(
    token_id: str,
    db_path: Path | str | None = None,
) -> bool:
    """Revokes a dashboard token. Returns True if revoked."""
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            UPDATE dashboard_tokens
            SET status = 'revoked', revoked_at = ?
            WHERE token_id = ? AND status = 'active'
            """,
            (now_iso, token_id),
        )
        conn.commit()
        return cursor.rowcount > 0

def create_ws_ticket(
    ticket_hash: str,
    tenant_id: str,
    expires_at: float,
    db_path: Path | str | None = None,
) -> bool:
    """Stores a single-use WebSocket ticket hash with an expiration timestamp."""
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO ws_tickets (ticket_hash, tenant_id, expires_at, used)
                VALUES (?, ?, ?, 0)
                """,
                (ticket_hash, tenant_id, expires_at),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def consume_ws_ticket(
    ticket_hash: str,
    current_time: float,
    db_path: Path | str | None = None,
) -> str | None:
    """
    Atomically validates and consumes a WebSocket ticket hash.
    Returns tenant_id if valid, unused, and unexpired.
    Returns None if missing, expired, or already used.
    """
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT tenant_id, expires_at, used
            FROM ws_tickets
            WHERE ticket_hash = ?
            """,
            (ticket_hash,),
        )
        row = cursor.fetchone()
        if not row:
            return None

        if row["used"] == 1 or current_time > float(row["expires_at"]):
            return None

        # Atomically mark ticket as used
        update_cursor = conn.execute(
            """
            UPDATE ws_tickets
            SET used = 1
            WHERE ticket_hash = ? AND used = 0
            """,
            (ticket_hash,),
        )
        conn.commit()
        if update_cursor.rowcount > 0:
            return str(row["tenant_id"])
        return None

def add_service_dependency(
    tenant_id: str,
    service_id: str,
    depends_on_id: str,
    is_simulated: bool = False,
    db_path: Path | str | None = None,
) -> bool:
    """Adds a directional dependency (service_id depends on depends_on_id) for a tenant."""
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO service_dependencies (tenant_id, service_id, depends_on_id, is_simulated)
                VALUES (?, ?, ?, ?)
                """,
                (tenant_id, service_id, depends_on_id, 1 if is_simulated else 0),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def list_service_dependencies(
    tenant_id: str,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Returns all configured dependencies for a tenant."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT id, tenant_id, service_id, depends_on_id, is_simulated, created_at
            FROM service_dependencies
            WHERE tenant_id = ?
            ORDER BY created_at ASC
            """,
            (tenant_id,),
        )
        return [dict(row) for row in cursor.fetchall()]

def delete_service_dependency(
    tenant_id: str,
    service_id: str,
    depends_on_id: str,
    db_path: Path | str | None = None,
) -> bool:
    """Removes a directional dependency for a tenant."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            DELETE FROM service_dependencies
            WHERE tenant_id = ? AND service_id = ? AND depends_on_id = ?
            """,
            (tenant_id, service_id, depends_on_id),
        )
        conn.commit()
        return cursor.rowcount > 0

def get_topology_for_tenant(
    tenant_id: str,
    db_path: Path | str | None = None,
):
    """Constructs and returns a ServiceTopology instance populated with tenant's configured dependencies."""
    from backend.topology import ServiceTopology
    topology = ServiceTopology(tenant_id=tenant_id)
    deps = list_service_dependencies(tenant_id=tenant_id, db_path=db_path)
    for row in deps:
        topology.add_dependency(row["service_id"], row["depends_on_id"])
        if row.get("is_simulated"):
            topology.is_simulated = True
    return topology

def record_heartbeat(
    collector_id: str,
    tenant_id: str,
    timestamp: datetime | None = None,
    db_path: Path | str | None = None,
) -> None:
    now_iso = (timestamp or datetime.now(timezone.utc)).isoformat()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO collectors (collector_id, tenant_id, last_seen, status)
            VALUES (?, ?, ?, 'online')
            ON CONFLICT(collector_id) DO UPDATE SET
                tenant_id = excluded.tenant_id,
                last_seen = excluded.last_seen,
                status = 'online'
            """,
            (collector_id, tenant_id, now_iso),
        )
        conn.commit()

def list_collectors(
    tenant_id: str | None = None,
    offline_threshold_seconds: int = 60,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    query = """
        SELECT c.collector_id, c.tenant_id, c.last_seen, c.status
        FROM collectors c
        LEFT JOIN registered_collectors rc ON c.collector_id = rc.collector_id
        WHERE (rc.status IS NULL OR rc.status != 'revoked')
    """
    params = []
    if tenant_id:
        query += " AND c.tenant_id = ?"
        params.append(tenant_id)
    query += " ORDER BY c.last_seen DESC"

    with get_connection(db_path) as conn:
        cursor = conn.execute(query, tuple(params))
        collectors = []
        for row in cursor.fetchall():
            item = dict(row)
            try:
                last_dt = normalize_to_utc(item["last_seen"])
                if (now - last_dt).total_seconds() > offline_threshold_seconds:
                    item["status"] = "offline"
                else:
                    item["status"] = "online"
            except Exception:
                item["status"] = "offline"
            collectors.append(item)
        return collectors

def save_event(event: OutboundTelemetryEvent, db_path: Path | str | None = None) -> bool:
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO telemetry_events (
                    event_id, tenant_id, collector_id, source_id,
                    event_timestamp, event_type, severity,
                    metric_name, metric_value, health_state, alert_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.tenant_id,
                    event.collector_id,
                    event.source_id,
                    normalize_to_utc(event.event_timestamp).isoformat(),
                    str(event.event_type.value if hasattr(event.event_type, "value") else event.event_type),
                    str(event.severity.value if hasattr(event.severity, "value") else event.severity),
                    event.metric_name,
                    event.metric_value,
                    str(event.health_state.value if hasattr(event.health_state, "value") else event.health_state),
                    event.alert_summary,
                ),
            )
            conn.commit()
            return True
    except sqlite3.IntegrityError:
        return False

def list_events(
    tenant_id: str | None = None,
    limit: int = 100,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    query = """
        SELECT event_id, tenant_id, collector_id, source_id,
               event_timestamp, event_type, severity,
               metric_name, metric_value, health_state, alert_summary, created_at
        FROM telemetry_events
    """
    params = []
    if tenant_id:
        query += " WHERE tenant_id = ?"
        params.append(tenant_id)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        cursor = conn.execute(query, tuple(params))
        return [dict(row) for row in cursor.fetchall()]

def get_recent_metric_history(
    tenant_id: str,
    metric_name: str,
    limit: int = 30,
    exclude_event_id: str | None = None,
    db_path: Path | str | None = None,
) -> list[float]:
    query = """
        SELECT metric_value FROM telemetry_events
        WHERE tenant_id = ? AND metric_name = ?
    """
    params = [tenant_id, metric_name]
    if exclude_event_id:
        query += " AND event_id != ?"
        params.append(exclude_event_id)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        cursor = conn.execute(query, tuple(params))
        rows = cursor.fetchall()
        return [float(r["metric_value"]) for r in rows]

def save_or_update_incident(incident: dict[str, Any], db_path: Path | str | None = None) -> None:
    details_str = json.dumps(incident.get("details", {}))
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO incidents (
                incident_id, tenant_id, severity, title, started_at, last_seen_at, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident["incident_id"],
                incident["tenant_id"],
                incident["severity"],
                incident["title"],
                incident["started_at"],
                incident["last_seen_at"],
                details_str,
            ),
        )
        conn.commit()

def find_correlating_incident(
    tenant_id: str,
    event_dt: datetime,
    window_seconds: int = 300,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Finds an incident for this tenant whose event-time span is within window_seconds of event_dt."""
    event_utc = normalize_to_utc(event_dt)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT incident_id, tenant_id, severity, title, started_at, last_seen_at, details_json
            FROM incidents
            WHERE tenant_id = ?
            ORDER BY last_seen_at DESC
            LIMIT 20
            """,
            (tenant_id,),
        )
        for row in cursor.fetchall():
            try:
                started_dt = normalize_to_utc(row["started_at"])
                last_seen_dt = normalize_to_utc(row["last_seen_at"])

                # Check if event falls inside or within window_seconds of the incident
                if started_dt <= event_utc <= last_seen_dt:
                    is_within = True
                elif event_utc > last_seen_dt:
                    is_within = (event_utc - last_seen_dt).total_seconds() <= window_seconds
                else:  # event_utc < started_dt (out of order arrival)
                    is_within = (started_dt - event_utc).total_seconds() <= window_seconds

                if is_within:
                    data = dict(row)
                    data["details"] = json.loads(data["details_json"])
                    return data
            except Exception:
                continue
    return None

def get_active_incident(
    tenant_id: str,
    max_age_seconds: int = 300,
    db_path: Path | str | None = None,
) -> dict[str, Any] | None:
    """Backwards-compatible convenience wrapper using current UTC timestamp."""
    return find_correlating_incident(
        tenant_id=tenant_id,
        event_dt=datetime.now(timezone.utc),
        window_seconds=max_age_seconds,
        db_path=db_path,
    )

def list_incidents(
    tenant_id: str | None = None,
    limit: int = 50,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    query = "SELECT incident_id, tenant_id, severity, title, started_at, last_seen_at, details_json FROM incidents"
    params = []
    if tenant_id:
        query += " WHERE tenant_id = ?"
        params.append(tenant_id)
    query += " ORDER BY last_seen_at DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        cursor = conn.execute(query, tuple(params))
        results = []
        for r in cursor.fetchall():
            item = dict(r)
            item["details"] = json.loads(item.pop("details_json"))
            results.append(item)
        return results
