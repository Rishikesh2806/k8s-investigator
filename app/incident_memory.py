"""Cross-session incident memory: what gets saved to Memory Bank, and when.

Only a short summary of each finished investigation is saved (resource, symptom,
root cause, fix), never the raw logs or tool output. That keeps memories small,
easy to match against a new alert, and free of anything the redaction step might
have missed in raw output.
"""

from __future__ import annotations

import logging
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.events import Event
from google.genai import types
from pydantic import ValidationError

from app.redaction import redact_secrets
from app.schemas import IncidentAnalysisReport

logger = logging.getLogger(__name__)

# Skip saving reports that found nothing useful to remember.
_NOT_WORTH_SAVING = {"inconclusive"}


def summarize_incident(report: IncidentAnalysisReport) -> str:
    """One compact, secret-free paragraph describing a finished investigation."""
    cause = report.primary_root_cause
    fixes = [
        step.action for step in report.remediation_steps if step.priority == "immediate"
    ] or [step.action for step in report.remediation_steps[:1]]
    parts = [
        f"Kubernetes incident on {', '.join(report.affected_resources) or 'unknown resources'}.",
        f"Symptom: {report.incident_summary}",
        f"Root cause ({cause.confidence} confidence): {cause.title}. {cause.explanation}",
    ]
    if fixes:
        parts.append(f"Fix: {' '.join(fixes)}")
    text, _ = redact_secrets(" ".join(parts))
    return text


def _text_of(content: types.Content | None) -> str:
    if not content or not content.parts:
        return ""
    return " ".join(part.text for part in content.parts if part.text)


def _user_request_text(callback_context: CallbackContext) -> str:
    """The person's own request, not the analyst's input.

    Inside the workflow, `user_content` of the analyst node is its node input
    (the investigator's findings JSON with commands and log quotes), so it is not
    used here. The workflow stamps such injected inputs with a node path; the
    person's message has none, so the latest user event without one is theirs.
    """
    for event in reversed(callback_context.session.events):
        if event.author != "user":
            continue
        node_info = getattr(event, "node_info", None)
        if node_info is not None and getattr(node_info, "path", None):
            continue
        if text := _text_of(event.content):
            return text
    return ""


async def save_incident_to_memory(callback_context: CallbackContext) -> None:
    """after_agent_callback on the analyst: save the finished report to memory.

    Memory is best effort: if no memory service is configured (local runs, unit
    tests) or the Memory Bank call fails, the investigation still returns its
    report.
    """
    raw: Any = callback_context.state.get("incident_report")
    if raw is None:
        return None
    try:
        report = IncidentAnalysisReport.model_validate(raw)
    except ValidationError:
        return None
    if report.primary_root_cause.confidence in _NOT_WORTH_SAVING:
        return None

    request, _ = redact_secrets(_user_request_text(callback_context))
    events = [
        Event(
            author="user",
            content=types.Content(
                role="user", parts=[types.Part.from_text(text=request or "Investigate")]
            ),
        ),
        Event(
            author="k8s_investigator",
            content=types.Content(
                role="model",
                parts=[types.Part.from_text(text=summarize_incident(report))],
            ),
        ),
    ]
    try:
        await callback_context.add_events_to_memory(
            events=events, custom_metadata={"force_flush": True}
        )
    except ValueError:
        logger.debug("No memory service configured; incident not saved.")
    except Exception:  # Memory Bank outage must not fail the investigation.
        logger.warning("Saving incident to Memory Bank failed.", exc_info=True)
    return None
