from contextlib import asynccontextmanager
import hashlib
import os
import secrets
import time
import uuid
from fastapi import (
    FastAPI,
    HTTPException,
    Depends,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from shared.schemas import (
    OutboundTelemetryEvent,
    HeartbeatRequest,
    CollectorRegisterRequest,
    CollectorRegisterResponse,
    ServiceDependencyRequest,
    DashboardTokenCreateRequest,
    DashboardTokenCreateResponse,
    WsTicketResponse,
)
from backend.database import (
    init_db,
    save_event,
    list_events,
    list_incidents,
    record_heartbeat,
    list_collectors,
    register_collector,
    revoke_collector,
    add_service_dependency,
    delete_service_dependency,
    get_topology_for_tenant,
    create_dashboard_token,
    revoke_dashboard_token,
    create_ws_ticket,
    consume_ws_ticket,
)
from backend.auth import (
    verify_collector_token,
    verify_admin_key,
    verify_dashboard_viewer,
    verify_tenant_read_access,
    CollectorIdentity,
    DashboardIdentity,
    TenantReadIdentity,
)
from backend.aiops import process_telemetry_event

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(title="DATA CAT SaaS Core", lifespan=lifespan)

# Configurable CORS origins (restricted to authorized dashboard and collector hosts)
raw_origins = os.environ.get(
    "DATA_CAT_ALLOWED_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5000,http://127.0.0.1:5000",
)
allowed_origins = [orig.strip() for orig in raw_origins.split(",") if orig.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

class ConnectionManager:
    def __init__(self):
        # Maps tenant_id -> set of active WebSockets
        self.tenant_connections: dict[str, set[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, tenant_id: str):
        await websocket.accept()
        if tenant_id not in self.tenant_connections:
            self.tenant_connections[tenant_id] = set()
        self.tenant_connections[tenant_id].add(websocket)

    def disconnect(self, websocket: WebSocket, tenant_id: str):
        if tenant_id in self.tenant_connections:
            self.tenant_connections[tenant_id].discard(websocket)
            if not self.tenant_connections[tenant_id]:
                del self.tenant_connections[tenant_id]

    async def broadcast_to_tenant(self, tenant_id: str, message: dict):
        if tenant_id in self.tenant_connections:
            dead_sockets = set()
            for connection in list(self.tenant_connections[tenant_id]):
                try:
                    await connection.send_json(message)
                except Exception:
                    dead_sockets.add(connection)
            for dead in dead_sockets:
                self.disconnect(dead, tenant_id)

ws_manager = ConnectionManager()

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "data-cat-saas-core"}

# --- Administrative Endpoints (DATA_CAT_ADMIN_KEY) ---

@app.post("/api/v1/collectors/register", status_code=status.HTTP_201_CREATED, response_model=CollectorRegisterResponse)
def register_collector_endpoint(
    req: CollectorRegisterRequest,
    _: str = Depends(verify_admin_key),
):
    """
    Registers a new collector scoped to an authoritative tenant ID.
    Requires administrator authentication (DATA_CAT_ADMIN_KEY).
    Returns the generated raw token ONLY ONCE.
    """
    raw_token = f"dcat_tok_{secrets.token_urlsafe(32)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    ok = register_collector(
        collector_id=req.collector_id,
        tenant_id=req.tenant_id,
        token_hash=token_hash,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Collector with id '{req.collector_id}' already registered",
        )

    return CollectorRegisterResponse(
        status="registered",
        collector_id=req.collector_id,
        tenant_id=req.tenant_id,
        token=raw_token,
    )

@app.post("/api/v1/collectors/{collector_id}/revoke")
def revoke_collector_endpoint(
    collector_id: str,
    _: str = Depends(verify_admin_key),
):
    """Revokes a collector's credentials. Requires administrator authentication."""
    revoked = revoke_collector(collector_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Collector '{collector_id}' not found or already revoked",
        )
    return {"status": "revoked", "collector_id": collector_id}

@app.post("/api/v1/auth/dashboard-tokens", status_code=status.HTTP_201_CREATED, response_model=DashboardTokenCreateResponse)
def create_dashboard_token_endpoint(
    req: DashboardTokenCreateRequest,
    _: str = Depends(verify_admin_key),
):
    """
    Issues a new tenant-scoped dashboard viewer token.
    Requires administrator authentication.
    Stores only the SHA-256 hash and returns the raw token ONCE.
    """
    token_id = f"dash-{uuid.uuid4().hex[:10]}"
    raw_token = f"dcat_dash_{secrets.token_urlsafe(32)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    ok = create_dashboard_token(
        token_id=token_id,
        tenant_id=req.tenant_id,
        token_hash=token_hash,
        name=req.name,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Token creation failed or token id '{token_id}' collision",
        )

    return DashboardTokenCreateResponse(
        token_id=token_id,
        tenant_id=req.tenant_id,
        name=req.name,
        token=raw_token,
    )

@app.post("/api/v1/auth/dashboard-tokens/{token_id}/revoke")
def revoke_dashboard_token_endpoint(
    token_id: str,
    _: str = Depends(verify_admin_key),
):
    """Revokes a dashboard viewer token. Requires administrator authentication."""
    revoked = revoke_dashboard_token(token_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dashboard token '{token_id}' not found or already revoked",
        )
    return {"status": "revoked", "token_id": token_id}

# --- WebSocket Ticket & Connection Endpoints ---

@app.post("/api/v1/auth/ws-ticket", response_model=WsTicketResponse)
def issue_ws_ticket(
    auth_viewer: DashboardIdentity = Depends(verify_dashboard_viewer),
):
    """
    Generates a cryptographically secure, single-use WebSocket ticket.
    Valid for 30 seconds.
    Stores only its SHA-256 hash.
    """
    raw_ticket = f"dcat_wst_{secrets.token_urlsafe(32)}"
    ticket_hash = hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()
    expires_at = time.time() + 30.0

    create_ws_ticket(
        ticket_hash=ticket_hash,
        tenant_id=auth_viewer.tenant_id,
        expires_at=expires_at,
    )

    return WsTicketResponse(ticket=raw_ticket, expires_in=30)

@app.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(
    websocket: WebSocket,
    ticket: str | None = Query(None),
):
    """
    Tenant-partitioned WebSocket endpoint.
    Requires a valid, unexpired, single-use ticket.
    Consumes the ticket atomically during authentication.
    """
    if not ticket:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Missing ticket")
        return

    ticket_hash = hashlib.sha256(ticket.encode("utf-8")).hexdigest()
    tenant_id = consume_ws_ticket(ticket_hash, time.time())
    if not tenant_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid, expired, or already used ticket")
        return

    await ws_manager.connect(websocket, tenant_id)
    try:
        while True:
            # Keep socket open and await client heartbeats/messages
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, tenant_id)
    except Exception:
        ws_manager.disconnect(websocket, tenant_id)

# --- Telemetry Ingestion (Collector Credentials Only) ---

@app.post("/api/v1/telemetry", status_code=status.HTTP_201_CREATED)
async def ingest_telemetry(
    request: Request,
    auth_collector: CollectorIdentity = Depends(verify_collector_token),
):
    raw_bytes = await request.body()
    # Calculate hash directly on exact received wire bytes
    received_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        event = OutboundTelemetryEvent.model_validate_json(raw_bytes)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        )

    # Enforce tenant isolation against authenticated collector registration
    if not auth_collector.is_legacy:
        if event.tenant_id != auth_collector.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tenant mismatch: collector is registered to tenant '{auth_collector.tenant_id}', not '{event.tenant_id}'",
            )
        if event.collector_id != auth_collector.collector_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Collector ID mismatch: token belongs to '{auth_collector.collector_id}', not '{event.collector_id}'",
            )

    receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
    saved = save_event(event)
    if not saved:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "status": "duplicate",
                "detail": f"Event with id '{event.event_id}' already exists",
                "event_id": event.event_id,
                "server_receipt_id": receipt_id,
                "received_sha256": received_sha256,
                "delivery_status": "duplicate",
            },
        )

    # Run explainable AIOps analysis
    incident = process_telemetry_event(event)

    # Broadcast updates strictly to this tenant's active WebSocket pool
    await ws_manager.broadcast_to_tenant(
        event.tenant_id,
        {"type": "telemetry", "event": event.model_dump(mode="json")},
    )
    if incident:
        await ws_manager.broadcast_to_tenant(
            event.tenant_id,
            {"type": "incident", "incident": incident},
        )

    return {
        "status": "accepted",
        "event_id": event.event_id,
        "server_receipt_id": receipt_id,
        "received_sha256": received_sha256,
        "delivery_status": "delivered",
    }

@app.post("/api/v1/collectors/heartbeat")
def collector_heartbeat(
    payload: HeartbeatRequest,
    auth_collector: CollectorIdentity = Depends(verify_collector_token),
):
    # Enforce tenant isolation
    if not auth_collector.is_legacy:
        if payload.tenant_id != auth_collector.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tenant mismatch: collector is registered to tenant '{auth_collector.tenant_id}', not '{payload.tenant_id}'",
            )
        if payload.collector_id != auth_collector.collector_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Collector ID mismatch: token belongs to '{auth_collector.collector_id}', not '{payload.collector_id}'",
            )

    record_heartbeat(collector_id=payload.collector_id, tenant_id=payload.tenant_id)
    return {"status": "ok", "collector_id": payload.collector_id}

# --- Tenant Dashboard Read Endpoints ---

@app.get("/api/v1/telemetry")
def get_telemetry(
    tenant_id: str | None = None,
    limit: int = 100,
    auth_viewer: DashboardIdentity = Depends(verify_dashboard_viewer),
):
    """Returns telemetry events scoped strictly to the viewer's authoritative tenant."""
    if not auth_viewer.is_legacy:
        if tenant_id and tenant_id != auth_viewer.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tenant mismatch: credentials are scoped to '{auth_viewer.tenant_id}', not '{tenant_id}'",
            )
        target_tenant = auth_viewer.tenant_id
    else:
        target_tenant = tenant_id

    return {"events": list_events(tenant_id=target_tenant, limit=limit)}

@app.get("/api/v1/incidents")
def get_incidents(
    tenant_id: str | None = None,
    limit: int = 50,
    auth_viewer: DashboardIdentity = Depends(verify_dashboard_viewer),
):
    """Returns correlated incidents scoped strictly to the viewer's authoritative tenant."""
    if not auth_viewer.is_legacy:
        if tenant_id and tenant_id != auth_viewer.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Tenant mismatch: credentials are scoped to '{auth_viewer.tenant_id}', not '{tenant_id}'",
            )
        target_tenant = auth_viewer.tenant_id
    else:
        target_tenant = tenant_id

    return {"incidents": list_incidents(tenant_id=target_tenant, limit=limit)}

@app.get("/api/v1/collectors")
def get_collectors(
    tenant_id: str | None = None,
    auth_identity: TenantReadIdentity = Depends(verify_tenant_read_access),
):
    """
    Returns registered collectors.
    Dashboard viewers receive the complete collector inventory for their tenant.
    Collector tokens receive only their own collector record.
    """
    if not auth_identity.is_legacy:
        if tenant_id and tenant_id != auth_identity.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cross-tenant access forbidden: credentials belong to tenant '{auth_identity.tenant_id}'",
            )
        target_tenant = auth_identity.tenant_id
    else:
        target_tenant = tenant_id or "legacy-tenant"

    all_collectors = list_collectors(tenant_id=target_tenant)

    # Scoped collector tokens can see only their own collector record
    if auth_identity.role == "collector" and auth_identity.collector_id:
        return {"collectors": [c for c in all_collectors if c["collector_id"] == auth_identity.collector_id]}

    return {"collectors": all_collectors}

@app.get("/api/v1/topology")
def get_topology(
    tenant_id: str | None = None,
    auth_identity: TenantReadIdentity = Depends(verify_tenant_read_access),
):
    """
    Returns the service dependency topology for the authenticated tenant.
    Only dashboard viewers may retrieve tenant-wide service topology.
    Collector tokens are rejected with HTTP 403 Forbidden.
    """
    if auth_identity.role == "collector":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Collector tokens cannot access tenant-wide topology",
        )

    if not auth_identity.is_legacy:
        if tenant_id and tenant_id != auth_identity.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Cross-tenant access forbidden: credentials belong to '{auth_identity.tenant_id}'",
            )
        target_tenant = auth_identity.tenant_id
    else:
        target_tenant = tenant_id or "default-tenant"

    topology = get_topology_for_tenant(target_tenant)
    return topology.to_dict()

@app.post("/api/v1/topology", status_code=status.HTTP_201_CREATED)
def add_topology_dependency(
    req: ServiceDependencyRequest,
    tenant_id: str | None = None,
    auth_collector: CollectorIdentity = Depends(verify_collector_token),
):
    """Configures a directional dependency (service_id depends on depends_on_id) for the tenant."""
    if not auth_collector.is_legacy:
        target_tenant = auth_collector.tenant_id
    else:
        target_tenant = tenant_id or "default-tenant"

    ok = add_service_dependency(
        tenant_id=target_tenant,
        service_id=req.service_id,
        depends_on_id=req.depends_on_id,
        is_simulated=req.is_simulated,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Dependency '{req.service_id}' -> '{req.depends_on_id}' already exists",
        )
    return {"status": "created", "tenant_id": target_tenant, "service_id": req.service_id, "depends_on_id": req.depends_on_id}

@app.delete("/api/v1/topology")
def remove_topology_dependency(
    service_id: str,
    depends_on_id: str,
    auth_collector: CollectorIdentity = Depends(verify_collector_token),
):
    """Deletes a directional dependency for the authenticated tenant."""
    deleted = delete_service_dependency(
        tenant_id=auth_collector.tenant_id,
        service_id=service_id,
        depends_on_id=depends_on_id,
    )
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dependency not found")
    return {"status": "deleted"}
