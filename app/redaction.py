"""Deterministic secret and credential redaction for Kubernetes logs and tool outputs."""

from __future__ import annotations

import re
from typing import Any

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Bearer / Basic authorization headers and tokens
    (
        re.compile(
            r"(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token)\s+)([A-Za-z0-9._~+/=-]{6,})"
        ),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{12,})"),
        r"\1[REDACTED_TOKEN]",
    ),
    # JWTs (header.payload.signature)
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"
        ),
        "[REDACTED_JWT]",
    ),
    # Credentials embedded in URLs (scheme://user:password@host)
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
        r"\1[REDACTED_PASSWORD]\3",
    ),
    # Common key=value or key: value secret patterns
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|refresh_token|auth_token|token|private_key|aws_secret_access_key)\b\s*[:=]\s*['\"]?)([^\s'\",;}{]{4,})(['\"]?)"
        ),
        r"\1[REDACTED_SECRET]\3",
    ),
    # Google API keys (AIza...) and AWS access key IDs (AKIA...)
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY_ID]",
    ),
)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redacts sensitive tokens, keys, and passwords from text.

    Returns:
        A tuple of (redacted_text, replacement_count).
    """
    if not text:
        return text, 0

    total_replacements = 0
    redacted = text
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total_replacements += count
    return redacted, total_replacements


def redact_structure(value: Any) -> Any:
    """Recursively redacts secrets inside nested dicts, lists, and strings."""
    if isinstance(value, str):
        redacted, _ = redact_secrets(value)
        return redacted
    if isinstance(value, list):
        return [redact_structure(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_structure(item) for item in value)
    if isinstance(value, dict):
        return {k: redact_structure(v) for k, v in value.items()}
    return value
