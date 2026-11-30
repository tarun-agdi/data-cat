from enum import Enum

class HealthState(str, Enum):
    EXCELLENT = "Excellent"
    GOOD = "Good"
    FAIR = "Fair"
    POOR = "Poor"

class Severity(str, Enum):
    INFORMATIONAL = "informational"
    WARNING = "warning"
    CRITICAL = "critical"

class EventType(str, Enum):
    METRIC = "metric"
    HEALTH = "health"
    SECURITY = "security"
    NETWORK = "network"

ALLOW_LISTED_FIELDS = frozenset({
    "event_id",
    "tenant_id",
    "collector_id",
    "source_id",
    "event_timestamp",
    "event_type",
    "severity",
    "metric_name",
    "metric_value",
    "health_state",
    "alert_summary",
})
