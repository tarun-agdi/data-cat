"""
DATA CAT — Local Pseudonymizer
Applies HMAC-SHA256 deterministic pseudonymization to host identifiers, IPs, and source tags.
Customer salt remains protected inside the customer environment.
"""
import hashlib
import hmac
import os
import re

DEFAULT_SALT = b"datacat-default-customer-salt-secure-v1"

# Regex pattern to identify raw IP addresses or hostnames that must be pseudonymized
IP_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
HOSTNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]+\.(local|internal|corp|lan|localdomain)$", re.IGNORECASE)

def get_local_salt() -> bytes:
    """Retrieves customer salt from environment or local configuration."""
    env_salt = os.environ.get("DATA_CAT_SALT")
    if env_salt:
        return env_salt.encode("utf-8")
    return DEFAULT_SALT

def pseudonymize_identifier(
    raw_identifier: str,
    prefix: str = "src-pseudo",
    salt: bytes | None = None,
) -> str:
    """
    Computes a deterministic HMAC-SHA256 digest of raw_identifier.
    Returns: '{prefix}-{digest[:10]}'
    """
    if not raw_identifier:
        return f"{prefix}-unknown"

    active_salt = salt if salt is not None else get_local_salt()
    digest = hmac.new(active_salt, raw_identifier.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}-{digest[:10]}"

def should_pseudonymize(source_id: str) -> bool:
    """Checks if a source_id looks like a raw IP, FQDN hostname, or host identifier."""
    if not source_id:
        return False
    if IP_PATTERN.match(source_id) or HOSTNAME_PATTERN.match(source_id):
        return True
    # If explicitly starting with 'host-', 'server-', or 'ip-'
    lower = source_id.lower()
    if lower.startswith(("ip-", "host-", "server-", "node-", "srv-")):
        return True
    return False

def sanitize_source_id(source_id: str, salt: bytes | None = None) -> str:
    """Pseudonymizes raw host/IP source identifiers while passing through already-pseudonymized IDs."""
    if not source_id:
        return "src-pseudo-default"
    if source_id.startswith("src-pseudo-"):
        return source_id
    if should_pseudonymize(source_id):
        return pseudonymize_identifier(source_id, prefix="src-pseudo", salt=salt)
    return source_id
