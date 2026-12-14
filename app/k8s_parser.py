"""Deterministic parser for Kubernetes events, describe output, and structured logs."""

from __future__ import annotations

import json
import re
from typing import Any

from app.redaction import redact_secrets

_EVENT_LINE_RE = re.compile(
    r"^\s*(?:(?P<namespace>[a-z0-9-]+)\s+)?(?P<last_seen>\S+)\s+(?P<type>Normal|Warning)\s+(?P<reason>[A-Za-z0-9._-]+)\s+(?:(?P<object>\S+)\s+)?(?P<message>.+?)\s*$"
)
_DESCRIBE_EVENT_LINE_RE = re.compile(
    r"^\s*(?P<type>Normal|Warning)\s+(?P<reason>[A-Za-z0-9._-]+)\s+(?P<age>\S+(?:\s+\([^)]*\))?)\s+(?P<source>\S+)\s+(?P<message>.+?)\s*$"
)
_KV_FIELDS_RE = re.compile(
    r"^\s*(Name|Namespace|Node|Status|Reason|Message|State|Last State|Exit Code|Restart Count|Ready|Image|Type)\s*:\s*(.+?)\s*$"
)
_KNOWN_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OOMKilled", re.compile(r"\bOOMKilled\b|exit code\s*137", re.IGNORECASE)),
    ("CrashLoopBackOff", re.compile(r"\bCrashLoopBackOff\b", re.IGNORECASE)),
    (
        "ImagePullBackOff",
        re.compile(r"\b(?:ImagePullBackOff|ErrImagePull)\b", re.IGNORECASE),
    ),
    (
        "CreateContainerConfigError",
        re.compile(r"\bCreateContainerConfigError\b", re.IGNORECASE),
    ),
    ("FailedScheduling", re.compile(r"\bFailedScheduling\b", re.IGNORECASE)),
    (
        "ProbeFailure",
        re.compile(
            r"\b(?:Unhealthy|Liveness probe failed|Readiness probe failed)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "VolumeMountError",
        re.compile(r"\b(?:FailedMount|FailedAttachVolume)\b", re.IGNORECASE),
    ),
    ("Evicted", re.compile(r"\bEvicted\b", re.IGNORECASE)),
    (
        "ErrorOrPanic",
        re.compile(r"\b(?:FATAL|PANIC|Traceback \(most recent call last\)|ERROR)\b"),
    ),
    ("HTTP5xx", re.compile(r"\bstatus[=:\s]+5\d{2}\b|\bHTTP/\d(?:\.\d)?\"\s+5\d{2}\b")),
)


def parse_k8s_artifacts_text(text: str, source_name: str = "inline") -> dict[str, Any]:
    """Extracts structured Kubernetes events, describe fields, JSON logs, and error signals."""
    redacted_text, _ = redact_secrets(text)
    lines = redacted_text.splitlines()

    events: list[dict[str, Any]] = []
    describe_fields: list[dict[str, Any]] = []
    json_error_logs: list[dict[str, Any]] = []
    signal_hits: dict[str, list[dict[str, Any]]] = {}

    in_describe_events = False
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.startswith("Events:"):
            in_describe_events = True
            continue

        # Parse JSON log lines if applicable
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                level = str(parsed.get("level") or parsed.get("severity") or "").upper()
                msg = str(
                    parsed.get("msg")
                    or parsed.get("message")
                    or parsed.get("error")
                    or ""
                )
                ts = str(
                    parsed.get("ts")
                    or parsed.get("timestamp")
                    or parsed.get("time")
                    or ""
                )
                if level in {
                    "ERROR",
                    "FATAL",
                    "CRITICAL",
                    "WARN",
                    "WARNING",
                } or parsed.get("error"):
                    json_error_logs.append(
                        {
                            "line": line_no,
                            "timestamp": ts,
                            "level": level or "UNKNOWN",
                            "message": msg[:400],
                            "pod": str(
                                parsed.get("pod") or parsed.get("pod_name") or ""
                            ),
                            "namespace": str(parsed.get("namespace") or ""),
                        }
                    )

        # Parse describe Events table rows
        if in_describe_events:
            if stripped.startswith("----") or stripped.startswith("Type "):
                continue
            m_desc = _DESCRIBE_EVENT_LINE_RE.match(raw_line)
            if m_desc:
                events.append(
                    {
                        "line": line_no,
                        "type": m_desc.group("type"),
                        "reason": m_desc.group("reason"),
                        "age": m_desc.group("age"),
                        "source": m_desc.group("source"),
                        "message": m_desc.group("message"),
                    }
                )
                continue

        # Parse `kubectl get events` style rows
        m_ev = _EVENT_LINE_RE.match(raw_line)
        if m_ev:
            events.append(
                {
                    "line": line_no,
                    "namespace": m_ev.group("namespace") or "",
                    "last_seen": m_ev.group("last_seen"),
                    "type": m_ev.group("type"),
                    "reason": m_ev.group("reason"),
                    "object": m_ev.group("object") or "",
                    "message": m_ev.group("message"),
                }
            )
            continue

        # Parse `kubectl describe` key/value metadata
        m_kv = _KV_FIELDS_RE.match(raw_line)
        if m_kv:
            describe_fields.append(
                {
                    "line": line_no,
                    "field": m_kv.group(1),
                    "value": m_kv.group(2),
                }
            )

        # Detect well-known K8s failure signatures
        for sig_name, sig_re in _KNOWN_ERROR_PATTERNS:
            if sig_re.search(raw_line):
                hits = signal_hits.setdefault(sig_name, [])
                if len(hits) < 15:
                    hits.append({"line": line_no, "text": stripped[:400]})

    has_findings = bool(events or describe_fields or json_error_logs or signal_hits)
    return {
        "status": "success" if has_findings else "no_match",
        "source": source_name,
        "total_lines": len(lines),
        "events": events[:100],
        "describe_fields": describe_fields[:100],
        "json_error_logs": json_error_logs[:100],
        "signal_hits": signal_hits,
    }
