from datetime import datetime
import re
from pydantic import BaseModel, ConfigDict, field_validator
from shared.constants import HealthState, Severity, EventType, ALLOW_LISTED_FIELDS

# Common patterns for credentials / secrets that must never appear in alert_summary
SUSPICIOUS_SECRET_PATTERNS = re.compile(
    r"(bearer\s+[a-zA-Z0-9_\-\.]{15,}|password\s*[:=]\s*\S+|api[_\-]?key\s*[:=]\s*\S+|secret\s*[:=]\s*\S+)",
    re.IGNORECASE,
)

class OutboundTelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    tenant_id: str
    collector_id: str
    source_id: str
    event_timestamp: datetime
    event_type: EventType | str
    severity: Severity | str
    metric_name: str
    metric_value: float
    health_state: HealthState
    alert_summary: str

    @field_validator("alert_summary")
    @classmethod
    def reject_secrets_in_summary(cls, v: str) -> str:
        if SUSPICIOUS_SECRET_PATTERNS.search(v):
            raise ValueError("alert_summary contains sensitive credentials/secrets")
        return v

class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collector_id: str
    tenant_id: str

class CollectorRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collector_id: str
    tenant_id: str

class CollectorRegisterResponse(BaseModel):
    status: str
    collector_id: str
    tenant_id: str
    token: str

class ServiceDependencyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_id: str
    depends_on_id: str
    is_simulated: bool = False

class DashboardTokenCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str
    name: str

class DashboardTokenCreateResponse(BaseModel):
    token_id: str
    tenant_id: str
    name: str
    token: str

class WsTicketResponse(BaseModel):
    ticket: str
    expires_in: int = 30

def filter_to_allow_list(data: dict) -> dict:
    """Retains only allowed metadata fields, stripping all raw logs and secret fields."""
    return {k: v for k, v in data.items() if k in ALLOW_LISTED_FIELDS}
