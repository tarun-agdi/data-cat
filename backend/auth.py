import hashlib
import os
from dataclasses import dataclass
from fastapi import Header, HTTPException, status
from backend.database import get_registered_collector_by_hash, get_dashboard_token_by_hash

@dataclass
class CollectorIdentity:
    collector_id: str
    tenant_id: str
    status: str = "active"
    is_legacy: bool = False

@dataclass
class DashboardIdentity:
    token_id: str
    tenant_id: str
    name: str
    status: str = "active"
    is_legacy: bool = False

@dataclass
class TenantReadIdentity:
    tenant_id: str
    role: str  # "viewer" or "collector"
    collector_id: str | None = None
    is_legacy: bool = False

def _extract_token(
    header_val: str | None,
    authorization: str | None,
) -> str | None:
    if header_val:
        return header_val.strip()
    if authorization:
        if authorization.lower().startswith("bearer "):
            return authorization[7:].strip()
        return authorization.strip()
    return None

def verify_admin_key(
    x_admin_key: str | None = Header(None, alias="X-Admin-Key"),
    authorization: str | None = Header(None),
) -> str:
    """
    Authenticates administrative operations (such as registering/revoking collectors and dashboard tokens).
    Requires DATA_CAT_ADMIN_KEY in environment.
    """
    expected_key = os.environ.get("DATA_CAT_ADMIN_KEY")
    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication key is not configured on server",
        )

    provided = _extract_token(x_admin_key, authorization)
    if not provided or provided != expected_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid admin authorization key",
        )
    return provided

def verify_collector_token(
    x_collector_token: str | None = Header(None, alias="X-Collector-Token"),
    authorization: str | None = Header(None),
) -> CollectorIdentity:
    """
    Authenticates collectors using secure SHA-256 token hash lookup in the database.
    Derives authoritative tenant identity from the collector's registration.
    Rejects dashboard tokens with HTTP 403 Forbidden.
    """
    provided_token = _extract_token(x_collector_token, authorization)
    if not provided_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid collector authentication token",
        )

    token_hash = hashlib.sha256(provided_token.encode("utf-8")).hexdigest()

    # 1. Scoped collector token lookup
    record = get_registered_collector_by_hash(token_hash)
    if record:
        if record["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Collector credentials for '{record['collector_id']}' have been revoked",
            )
        return CollectorIdentity(
            collector_id=record["collector_id"],
            tenant_id=record["tenant_id"],
            status=record["status"],
            is_legacy=False,
        )

    # 2. Prevent role confusion: check if a dashboard token was passed to collector write endpoint
    dash_record = get_dashboard_token_by_hash(token_hash)
    if dash_record:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dashboard viewer tokens cannot perform collector write operations",
        )

    # 3. Development-only legacy authentication fallback (DISABLED by default)
    allow_legacy = os.environ.get("DATA_CAT_ENABLE_LEGACY_AUTH", "false").lower() in ("true", "1", "yes")
    expected_legacy_token = os.environ.get("DATA_CAT_COLLECTOR_TOKEN")

    if allow_legacy and expected_legacy_token and provided_token == expected_legacy_token:
        return CollectorIdentity(
            collector_id="legacy-collector",
            tenant_id="legacy-tenant",
            status="active",
            is_legacy=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid collector authentication token",
    )

def verify_dashboard_viewer(
    x_dashboard_token: str | None = Header(None, alias="X-Dashboard-Token"),
    x_collector_token: str | None = Header(None, alias="X-Collector-Token"),
    authorization: str | None = Header(None),
) -> DashboardIdentity:
    """
    Authenticates dashboard viewers using SHA-256 token hash lookup in dashboard_tokens.
    Rejects collector tokens with HTTP 403 Forbidden.
    """
    provided_token = _extract_token(x_dashboard_token, authorization)
    if not provided_token and x_collector_token:
        provided_token = x_collector_token.strip()

    if not provided_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid dashboard viewer token",
        )

    token_hash = hashlib.sha256(provided_token.encode("utf-8")).hexdigest()

    # 1. Scoped dashboard token lookup
    dash_record = get_dashboard_token_by_hash(token_hash)
    if dash_record:
        if dash_record["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard viewer token has been revoked",
            )
        return DashboardIdentity(
            token_id=dash_record["token_id"],
            tenant_id=dash_record["tenant_id"],
            name=dash_record["name"],
            status=dash_record["status"],
            is_legacy=False,
        )

    # 2. Prevent role confusion: check if a collector token was used for tenant-wide dashboard data
    col_record = get_registered_collector_by_hash(token_hash)
    if col_record:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Collector tokens cannot access tenant-wide dashboard data",
        )

    # 3. Development-only legacy fallback
    allow_legacy = os.environ.get("DATA_CAT_ENABLE_LEGACY_AUTH", "false").lower() in ("true", "1", "yes")
    expected_legacy_token = os.environ.get("DATA_CAT_COLLECTOR_TOKEN")
    if allow_legacy and expected_legacy_token and provided_token == expected_legacy_token:
        return DashboardIdentity(
            token_id="legacy-dash-token",
            tenant_id="legacy-tenant",
            name="Legacy Dev Viewer",
            status="active",
            is_legacy=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid dashboard viewer token",
    )

def verify_tenant_read_access(
    x_dashboard_token: str | None = Header(None, alias="X-Dashboard-Token"),
    x_collector_token: str | None = Header(None, alias="X-Collector-Token"),
    authorization: str | None = Header(None),
) -> TenantReadIdentity:
    """
    Used for endpoints (like GET /api/v1/collectors and GET /api/v1/topology) where both
    dashboard viewers and collectors need read access scoped to their authoritative tenant.
    """
    provided_token = _extract_token(x_dashboard_token or x_collector_token, authorization)
    if not provided_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials",
        )

    token_hash = hashlib.sha256(provided_token.encode("utf-8")).hexdigest()

    # 1. Try dashboard viewer
    dash_record = get_dashboard_token_by_hash(token_hash)
    if dash_record:
        if dash_record["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard viewer token has been revoked",
            )
        return TenantReadIdentity(
            tenant_id=dash_record["tenant_id"],
            role="viewer",
            collector_id=None,
            is_legacy=False,
        )

    # 2. Try collector
    col_record = get_registered_collector_by_hash(token_hash)
    if col_record:
        if col_record["status"] != "active":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Collector credentials for '{col_record['collector_id']}' have been revoked",
            )
        return TenantReadIdentity(
            tenant_id=col_record["tenant_id"],
            role="collector",
            collector_id=col_record["collector_id"],
            is_legacy=False,
        )

    # 3. Development-only legacy fallback
    allow_legacy = os.environ.get("DATA_CAT_ENABLE_LEGACY_AUTH", "false").lower() in ("true", "1", "yes")
    expected_legacy_token = os.environ.get("DATA_CAT_COLLECTOR_TOKEN")
    if allow_legacy and expected_legacy_token and provided_token == expected_legacy_token:
        return TenantReadIdentity(
            tenant_id="legacy-tenant",
            role="legacy",
            collector_id=None,
            is_legacy=True,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid authentication credentials",
    )
