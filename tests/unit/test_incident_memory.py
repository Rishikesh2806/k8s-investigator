"""Incident memory: what gets saved and that saving never breaks a run."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from google.adk.events import Event
from google.genai import types

from app.incident_memory import save_incident_to_memory, summarize_incident
from app.schemas import IncidentAnalysisReport

REPORT = {
    "incident_summary": "nginx pod stuck in ImagePullBackOff",
    "severity": "high",
    "affected_resources": ["pod/nginx-abc", "deployment/nginx"],
    "primary_root_cause": {
        "title": "Image tag does not exist",
        "confidence": "high",
        "explanation": "Pull of nginx:doesnotexist failed: manifest unknown. password=hunter2",
        "supporting_evidence_ids": ["E1"],
    },
    "remediation_steps": [
        {"priority": "immediate", "action": "Set the deployment image to a valid tag."}
    ],
    "evidence_sufficiency": "sufficient",
}


def _node_input_event(text):
    event = Event(
        author="user",
        content=types.Content(role="user", parts=[types.Part.from_text(text=text)]),
    )
    event.node_info.path = "k8s_investigator/analyst"
    return event


class FakeContext:
    def __init__(self, report, fail=None):
        self.state = {"incident_report": report}
        # The analyst node's input (findings JSON) must not be saved as the request.
        self.user_content = types.Content(
            role="user",
            parts=[types.Part.from_text(text='{"sources": ["kubectl ..."]}')],
        )
        self.session = SimpleNamespace(
            events=[
                Event(
                    author="user",
                    content=types.Content(
                        role="user",
                        parts=[types.Part.from_text(text="Why is nginx failing?")],
                    ),
                ),
                Event(
                    author="investigator", content=types.Content(role="model", parts=[])
                ),
                _node_input_event('{"user_request": "...", "evidence": ["log line"]}'),
            ]
        )
        self.saved = []
        self._fail = fail

    async def add_events_to_memory(self, *, events, custom_metadata=None):
        if self._fail:
            raise self._fail
        self.saved.append(SimpleNamespace(events=events, metadata=custom_metadata))


def test_summary_has_cause_fix_and_no_secret():
    text = summarize_incident(IncidentAnalysisReport.model_validate(REPORT))
    assert "pod/nginx-abc" in text
    assert "Image tag does not exist" in text
    assert "valid tag" in text
    assert "hunter2" not in text


@pytest.mark.asyncio
async def test_saves_request_and_summary_only():
    ctx = FakeContext(REPORT)
    await save_incident_to_memory(ctx)
    (call,) = ctx.saved
    texts = [e.content.parts[0].text for e in call.events]
    assert texts[0] == "Why is nginx failing?"
    assert "Image tag does not exist" in texts[1]


@pytest.mark.asyncio
async def test_skips_inconclusive_and_missing_reports():
    inconclusive = {
        **REPORT,
        "primary_root_cause": {
            **REPORT["primary_root_cause"],
            "confidence": "inconclusive",
        },
    }
    for report in (inconclusive, None, {"bad": "shape"}):
        ctx = FakeContext(report)
        await save_incident_to_memory(ctx)
        assert ctx.saved == []


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ValueError("no service"), RuntimeError("outage")])
async def test_memory_failure_does_not_raise(error):
    await save_incident_to_memory(FakeContext(REPORT, fail=error))
