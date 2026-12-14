"""Full-pipeline e2e tests: the real agent investigates the live broken scenarios.

These call the model (configured in .env) and the live cluster. They check which
tools the investigator chose and that the final report names the real cause.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from app.agent import app
from app.report_formatter import is_mutating_command
from tests.e2e import cluster


@dataclass
class Investigation:
    tool_calls: list[tuple[str, dict]]
    report: str

    @property
    def tool_names(self) -> set[str]:
        return {name for name, _ in self.tool_calls}


def _investigate(prompt: str) -> Investigation:
    session_service = InMemorySessionService()
    session = session_service.create_session_sync(user_id="e2e", app_name=app.name)
    runner = Runner(app=app, session_service=session_service)
    message = types.Content(role="user", parts=[types.Part.from_text(text=prompt)])

    tool_calls: list[tuple[str, dict]] = []
    report = ""
    for event in runner.run(user_id="e2e", session_id=session.id, new_message=message):
        tool_calls += [
            (c.name or "", dict(c.args or {})) for c in event.get_function_calls()
        ]
        if event.author == "k8s_investigator" and event.content and event.content.parts:
            report = "".join(p.text or "" for p in event.content.parts) or report
    return Investigation(tool_calls, report)


def _check_report_quality(report: str) -> None:
    """Checks every agent report: safe Verify lines, exact sources, real times."""
    for line in report.splitlines():
        if line.strip().startswith("- Verify: `"):
            cmd = line.split("`")[1]
            assert not is_mutating_command(cmd), f"mutating Verify command: {cmd}"
    # Remediation must not invent secrets or try to edit a pod in place.
    remediation = report.split("## Recommended Remediation")[1]
    assert "[REDACTED" not in remediation, f"invented credential:\n{remediation}"
    assert not re.search(r"kubectl (set|patch|edit)\b[^`]*\bpods?[/ ]", remediation), (
        f"fix mutates a pod in place:\n{remediation}"
    )
    # Evidence sources keep their full command, e.g. the pod field selector.
    for line in report.splitlines():
        if "source: `kubectl get events" in line:
            assert "--field-selector" in line, f"shortened source: {line}"
    timeline = report.split("## Timeline of Events")[1].split("## ")[0]
    rows = [r for r in timeline.splitlines() if r.startswith("| `")]
    assert rows, "empty timeline"
    dated = [r for r in rows if not r.startswith("| `unknown`")]
    assert len(dated) * 2 >= len(rows), f"most timestamps unknown: {timeline}"


def test_agent_diagnoses_crashloop_from_live_logs(live_cluster: str) -> None:
    result = _investigate(
        f"Pod {cluster.CRASH_POD} in namespace {live_cluster} keeps restarting. "
        "Find out why."
    )
    print(result.tool_calls, result.report, sep="\n\n")

    assert {"get_pod_logs", "get_pod_events"} <= result.tool_names
    # Never asks for / reads a local file for a live pod question.
    assert not {"list_log_artifacts", "read_log_slice"} & result.tool_names
    assert "## Root Cause Analysis" in result.report
    assert "DATABASE_URL" in result.report
    _check_report_quality(result.report)


def test_agent_links_failure_to_bad_rollout(live_cluster: str) -> None:
    result = _investigate(
        f"The {cluster.DEPLOYMENT} deployment in namespace {live_cluster} stopped "
        "rolling out after our latest change. What went wrong?"
    )
    print(result.tool_calls, result.report, sep="\n\n")

    assert "get_deployment_history" in result.tool_names
    assert "get_pod_events" in result.tool_names
    assert "## Root Cause Analysis" in result.report
    assert cluster.BAD_IMAGE in result.report
    _check_report_quality(result.report)
