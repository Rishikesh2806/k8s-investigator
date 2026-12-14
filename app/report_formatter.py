"""Deterministic post-analysis formatter and citation integrity checker."""

from __future__ import annotations

from typing import Any

from google.adk.events.event import Event
from google.genai import types
from pydantic import ValidationError

from app.redaction import redact_secrets
from app.schemas import IncidentAnalysisReport

# kubectl verbs (and `rollout` subcommands) that change the cluster.
_MUTATING_KUBECTL_VERBS = frozenset(
    {
        "apply", "create", "delete", "patch", "replace", "edit", "scale",
        "set", "label", "annotate", "taint", "drain", "cordon", "uncordon",
        "exec", "run", "expose", "autoscale", "cp", "port-forward", "attach",
        "debug", "proxy",
    }
)  # fmt: skip
_MUTATING_ROLLOUT_SUBCOMMANDS = frozenset({"undo", "restart", "pause", "resume"})
_MUTATING_HELM_VERBS = frozenset(
    {"install", "upgrade", "rollback", "uninstall", "delete"}
)
# Global kubectl flags that take a separate value (`-n prod`).
_FLAGS_WITH_VALUE = frozenset(
    {
        "-n",
        "--namespace",
        "--context",
        "--kubeconfig",
        "--cluster",
        "--user",
        "-s",
        "--server",
    }
)


def _split_shell_commands(command: str) -> list[str]:
    """Splits `a && b; c` into commands, ignoring separators inside quotes."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
        elif command.startswith("&&", i) or command.startswith("||", i) or ch == ";":
            parts.append("".join(current))
            current = []
            i += 1 if ch == ";" else 2
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()]


def is_mutating_command(command: str) -> bool:
    """True if a single shell command would change the cluster (kubectl/helm)."""
    tokens = command.split("|")[0].split()
    if not tokens:
        return False
    tool = tokens[0].lower()
    if tool not in {"kubectl", "kubectl.exe", "helm", "oc"}:
        return False
    words: list[str] = []
    skip_next = False
    for token in tokens[1:]:
        if skip_next:
            skip_next = False
            continue
        if token.startswith("-"):
            skip_next = token in _FLAGS_WITH_VALUE
            continue
        words.append(token.lower())
    if not words:
        return False
    if tool == "helm":
        return words[0] in _MUTATING_HELM_VERBS
    if words[0] == "rollout":
        return len(words) > 1 and words[1] in _MUTATING_ROLLOUT_SUBCOMMANDS
    return words[0] in _MUTATING_KUBECTL_VERBS


def split_remediation_commands(
    fix_command: str, verification_command: str
) -> tuple[list[str], list[str]]:
    """Returns (fix commands, read-only verify commands) for one remediation step.

    Any cluster-changing command the model put in `verification_command` is
    moved to the fix commands, so a "Verify" line is always safe to run.
    """
    fixes = _split_shell_commands(fix_command)
    verifies: list[str] = []
    for cmd in _split_shell_commands(verification_command):
        (fixes if is_mutating_command(cmd) else verifies).append(cmd)
    return fixes, verifies


def render_markdown_report(report: IncidentAnalysisReport) -> str:
    """Renders a validated IncidentAnalysisReport into structured Markdown with evidence citations."""
    evidence_by_id = {item.evidence_id: item for item in report.supporting_evidence}

    lines: list[str] = [
        "# Kubernetes Incident Investigation Report",
        "",
        "## Summary & Severity",
        f"- **Severity**: `{report.severity}`",
        f"- **Evidence Sufficiency**: `{report.evidence_sufficiency}`",
        f"- **Summary**: {report.incident_summary}",
        "",
        "## Affected Resources",
    ]

    if report.affected_resources:
        for res in report.affected_resources:
            lines.append(f"- `{res}`")
    else:
        lines.append("- None identified from available evidence.")

    if report.related_past_incidents:
        lines.extend(["", "## Seen Before (from memory)"])
        lines.extend(f"- {item}" for item in report.related_past_incidents)

    primary = report.primary_root_cause
    missing_refs = [
        eid for eid in primary.supporting_evidence_ids if eid not in evidence_by_id
    ]
    cite_str = (
        ", ".join(f"`{eid}`" for eid in primary.supporting_evidence_ids)
        or "_none cited_"
    )

    lines.extend(
        [
            "",
            "## Root Cause Analysis",
            f"### Primary Root Cause: {primary.title} (Confidence: `{primary.confidence}`)",
            primary.explanation,
            f"- **Supporting Evidence IDs**: {cite_str}",
        ]
    )
    if missing_refs:
        lines.append(
            f"- **Citation Check Note**: Unresolved evidence reference(s): {', '.join(missing_refs)}"
        )
    if primary.disconfirming_or_missing_evidence:
        lines.append("- **Limitations / Missing Evidence**:")
        for gap_note in primary.disconfirming_or_missing_evidence:
            lines.append(f"  - {gap_note}")

    if report.alternative_hypotheses:
        lines.extend(["", "### Alternative Hypotheses"])
        for hyp in report.alternative_hypotheses:
            hyp_cites = (
                ", ".join(f"`{eid}`" for eid in hyp.supporting_evidence_ids)
                or "_none cited_"
            )
            lines.append(
                f"- **{hyp.title}** (Confidence: `{hyp.confidence}`): {hyp.explanation} [Evidence: {hyp_cites}]"
            )

    lines.extend(["", "## Timeline of Events"])
    if report.timeline:
        lines.append("| Timestamp | Source | Event | Evidence |")
        lines.append("|---|---|---|---|")
        for entry in report.timeline:
            ev_cell = f"`{entry.evidence_id}`" if entry.evidence_id else "-"
            safe_event = entry.event.replace("|", "\\|")
            safe_source = entry.source.replace("|", "\\|")
            lines.append(
                f"| `{entry.timestamp}` | `{safe_source}` | {safe_event} | {ev_cell} |"
            )
    else:
        lines.append("- Insufficient timestamped events to build a timeline.")

    lines.extend(["", "## Supporting Evidence"])
    if report.supporting_evidence:
        for item in report.supporting_evidence:
            lines.extend(
                [
                    f"- **[{item.evidence_id}]** `{item.resource}` — source: `{item.source}` | time: `{item.timestamp}`",
                    f"  - Relevance: {item.relevance}",
                    f"  - Verbatim quote: `{item.quote}`",
                ]
            )
    else:
        lines.append("- No direct supporting evidence captured.")

    if report.data_gaps:
        lines.extend(["", "## Data Gaps & Unreachable Sources"])
        for gap in report.data_gaps:
            lines.append(f"- **`{gap.source}`** (`{gap.reason}`): {gap.impact}")

    lines.extend(["", "## Recommended Remediation & Next Checks"])
    if report.remediation_steps:
        for step in report.remediation_steps:
            lines.append(f"- **[{step.priority}]** {step.action}")
            fixes, verifies = split_remediation_commands(
                step.fix_command, step.verification_command
            )
            for cmd in fixes:
                lines.append(
                    f"  - Fix (changes the cluster; review before running): `{cmd}`"
                )
            for cmd in verifies:
                lines.append(f"  - Verify: `{cmd}`")
    else:
        lines.append(
            "- Collect additional pod logs (`kubectl logs --previous`) and cluster events before taking action."
        )

    rendered, _ = redact_secrets("\n".join(lines))
    return rendered


def format_report(node_input: Any) -> Event:
    """Workflow terminal node that formats the IncidentAnalysisReport into user-facing Markdown."""
    if isinstance(node_input, IncidentAnalysisReport):
        markdown = render_markdown_report(node_input)
    elif isinstance(node_input, dict):
        try:
            parsed = IncidentAnalysisReport.model_validate(node_input)
            markdown = render_markdown_report(parsed)
        except ValidationError as exc:
            raw, _ = redact_secrets(str(node_input))
            markdown = (
                "## Investigation Output (Schema Fallback)\n\n"
                f"Could not validate structured report ({exc}). Raw analysis:\n\n```text\n{raw}\n```"
            )
    else:
        raw, _ = redact_secrets(str(node_input or "No analysis output produced."))
        markdown = raw

    return Event(
        author="k8s_investigator",
        content=types.Content(
            role="model",
            parts=[types.Part.from_text(text=markdown)],
        ),
        output=markdown,
    )
