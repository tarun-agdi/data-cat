"""
DATA CAT — Local Secret Scrubber
Detects and scrubs credentials, API keys, tokens, passwords, and private keys from strings.
"""
import re

# Comprehensive patterns for sensitive credentials
CREDENTIAL_PATTERNS = [
    # Authorization headers & tokens
    (re.compile(r"bearer\s+[a-zA-Z0-9_\-\.]{15,}", re.IGNORECASE), "bearer [REDACTED_SECRET]"),
    (re.compile(r"basic\s+[a-zA-Z0-9+/=]{15,}", re.IGNORECASE), "basic [REDACTED_SECRET]"),
    # Common key=value secret assignments
    (re.compile(r"(password|passwd|pwd)\s*[:=]\s*[^\s,;]+", re.IGNORECASE), r"\1=[REDACTED_SECRET]"),
    (re.compile(r"(api[_\-]?key|apikey)\s*[:=]\s*[^\s,;]+", re.IGNORECASE), r"\1=[REDACTED_SECRET]"),
    (re.compile(r"(secret|secret[_\-]?key)\s*[:=]\s*[^\s,;]+", re.IGNORECASE), r"\1=[REDACTED_SECRET]"),
    (re.compile(r"(token|auth[_\-]?token)\s*[:=]\s*[^\s,;]+", re.IGNORECASE), r"\1=[REDACTED_SECRET]"),
    # Well-known provider API key formats
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}", re.IGNORECASE), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"sk_(live|test)_[0-9a-zA-Z]{20,}", re.IGNORECASE), "[REDACTED_API_KEY]"),
    (re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE), "[REDACTED_AWS_KEY]"),
    # Private key blocks
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", re.IGNORECASE), "[REDACTED_PRIVATE_KEY]"),
]

def scrub_text(text: str) -> tuple[str, bool]:
    """
    Scans a string and replaces all matching credentials with redaction markers.
    Returns (scrubbed_text, was_scrubbed).
    """
    if not text or not isinstance(text, str):
        return text, False

    scrubbed = text
    was_modified = False

    for pattern, replacement in CREDENTIAL_PATTERNS:
        new_text, count = pattern.subn(replacement, scrubbed)
        if count > 0:
            scrubbed = new_text
            was_modified = True

    return scrubbed, was_modified
