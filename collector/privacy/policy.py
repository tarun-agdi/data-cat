"""
DATA CAT — Privacy Policy Engine
Enforces explicit allow-listing, secret scrubbing, and source pseudonymization.
Audits which fields were accepted, scrubbed, or rejected.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
from typing import Any

from shared.constants import ALLOW_LISTED_FIELDS
from shared.schemas import OutboundTelemetryEvent, filter_to_allow_list
from collector.privacy.scrubber import scrub_text
from collector.privacy.pseudonymizer import sanitize_source_id

logger = logging.getLogger("privacy-policy")

POLICY_VERSION = "1.0.0"

@dataclass
class PolicyDecision:
    event_id: str
    policy_version: str
    allowed_fields: list[str]
    scrubbed_fields: list[str]
    rejected_fields: list[str]
    was_pseudonymized: bool
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

# In-memory recent policy decisions log for local audit inspection
_RECENT_DECISIONS: list[PolicyDecision] = []
MAX_DECISIONS_HISTORY = 200

def record_policy_decision(decision: PolicyDecision) -> None:
    global _RECENT_DECISIONS
    _RECENT_DECISIONS.append(decision)
    if len(_RECENT_DECISIONS) > MAX_DECISIONS_HISTORY:
        _RECENT_DECISIONS = _RECENT_DECISIONS[-MAX_DECISIONS_HISTORY:]

def get_recent_policy_decisions(limit: int = 50) -> list[PolicyDecision]:
    """Returns the most recent local policy decisions."""
    return _RECENT_DECISIONS[-limit:]

def get_decision_for_event(event_id: str) -> PolicyDecision | None:
    """Finds the policy decision for a specific event_id, if recorded."""
    for d in reversed(_RECENT_DECISIONS):
        if d.event_id == event_id:
            return d
    return None

def clear_policy_decisions() -> None:
    global _RECENT_DECISIONS
    _RECENT_DECISIONS.clear()

def enforce_privacy_policy(
    candidate: dict,
    salt: bytes | None = None,
) -> tuple[OutboundTelemetryEvent, PolicyDecision]:
    """
    Applies the full local privacy pipeline:
    1. Secret Scrubbing: Redacts credentials from string fields (e.g. alert_summary).
    2. Pseudonymization: Transforms raw host/IP source identifiers using HMAC-SHA256.
    3. Allow-List Enforcement: Identifies and strips any non-allow-listed fields.
    4. Audit Decision: Records field-level decisions (names only, never secret values).
    5. Schema Validation: Constructs validated OutboundTelemetryEvent.
    """
    scrubbed_fields: list[str] = []
    rejected_fields: list[str] = []
    allowed_fields: list[str] = []
    was_pseudonymized = False

    processed = dict(candidate)

    # 1. Secret Scrubbing on text fields
    for field_name in ("alert_summary",):
        if field_name in processed and isinstance(processed[field_name], str):
            scrubbed_val, was_modified = scrub_text(processed[field_name])
            if was_modified:
                processed[field_name] = scrubbed_val
                scrubbed_fields.append(field_name)

    # 2. Source ID Pseudonymization
    raw_source = processed.get("source_id", "src-host")
    clean_source = sanitize_source_id(raw_source, salt=salt)
    if clean_source != raw_source:
        was_pseudonymized = True
        processed["source_id"] = clean_source

    # 3. Categorize fields into allowed vs rejected
    for key in candidate.keys():
        if key in ALLOW_LISTED_FIELDS:
            allowed_fields.append(key)
        else:
            # Audit field name only - NEVER log the raw value!
            rejected_fields.append(key)

    # 4. Strict filter to allow-list
    clean_record = filter_to_allow_list(processed)

    # 5. Schema validation via Pydantic
    event = OutboundTelemetryEvent(**clean_record)

    decision = PolicyDecision(
        event_id=event.event_id,
        policy_version=POLICY_VERSION,
        allowed_fields=allowed_fields,
        scrubbed_fields=scrubbed_fields,
        rejected_fields=rejected_fields,
        was_pseudonymized=was_pseudonymized,
    )
    record_policy_decision(decision)

    if rejected_fields:
        logger.info(f"Privacy policy {POLICY_VERSION} rejected {len(rejected_fields)} unapproved fields for {event.event_id}: {rejected_fields}")

    if scrubbed_fields:
        logger.warning(f"Privacy policy {POLICY_VERSION} scrubbed credentials in fields: {scrubbed_fields} for {event.event_id}")

    return event, decision
