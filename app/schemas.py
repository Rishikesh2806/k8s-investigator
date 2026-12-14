"""Pydantic schemas for the Kubernetes investigation and post-investigation analysis workflow."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    """A single grounded piece of evidence collected from logs, events, or kubectl."""

    evidence_id: str = Field(description="Short unique ID such as E1, E2, E3.")
    source: str = Field(
        description="Where the evidence came from (e.g., file path, pasted_input, kubectl logs, kubectl events)."
    )
    resource: str = Field(
        description="Kubernetes resource involved (e.g., pod/payments-api-7d9f, node/worker-2, or unknown)."
    )
    timestamp: str = Field(
        default="unknown",
        description="Timestamp or relative age observed in the artifact, or 'unknown' if absent.",
    )
    quote: str = Field(
        description="Exact verbatim excerpt (redacted of secrets) from the inspected source."
    )
    relevance: str = Field(
        description="Why this evidence matters to the investigation."
    )


class DataGap(BaseModel):
    """Records missing, unreadable, or unreachable sources discovered during investigation."""

    source: str = Field(
        description="Target file, directory, or cluster resource/context."
    )
    reason: str = Field(
        description="Why it could not be read (e.g., not_found, unreachable, no_match)."
    )
    impact: str = Field(description="How this gap affects certainty of the root cause.")


class InvestigationFindings(BaseModel):
    """Structured output from the investigation stage passed to the post-investigation analyst."""

    user_request: str = Field(
        description="Summary of what the user asked to investigate."
    )
    sources_inspected: list[str] = Field(
        default_factory=list,
        description="List of offline files, inline inputs, or live kubectl commands successfully inspected.",
    )
    affected_resources: list[str] = Field(
        default_factory=list,
        description="Pods, containers, deployments, nodes, or services showing anomalies.",
    )
    evidence_items: list[EvidenceItem] = Field(
        default_factory=list,
        description="All verbatim evidence items gathered during investigation.",
    )
    timeline_clues: list[str] = Field(
        default_factory=list,
        description="Chronological clues observed across artifacts.",
    )
    data_gaps: list[DataGap] = Field(
        default_factory=list,
        description="Any missing files, empty outputs, or unreachable cluster sources.",
    )
    investigation_notes: str = Field(
        default="",
        description="Concise factual summary of observations without speculation.",
    )
    related_past_incidents: list[str] = Field(
        default_factory=list,
        description=(
            "Past incidents recalled from memory that match this one (resource, "
            "symptom, earlier root cause), each marked as confirmed or not "
            "confirmed by this investigation's live evidence. Empty if none."
        ),
    )


class RootCauseHypothesis(BaseModel):
    """A primary or alternative root cause hypothesis backed by cited evidence IDs."""

    title: str = Field(description="Short name of the root cause.")
    confidence: Literal["high", "medium", "low", "inconclusive"] = Field(
        description="Confidence level based strictly on collected evidence."
    )
    explanation: str = Field(
        description="Detailed technical explanation linking symptoms to root cause."
    )
    supporting_evidence_ids: list[str] = Field(
        default_factory=list,
        description="Evidence IDs from supporting_evidence (e.g., ['E1', 'E3']).",
    )
    disconfirming_or_missing_evidence: list[str] = Field(
        default_factory=list,
        description="Missing data or counter-evidence that limits confidence.",
    )


class TimelineEntry(BaseModel):
    """A correlated chronological event in the incident timeline."""

    timestamp: str = Field(description="Timestamp or relative age.")
    source: str = Field(description="Source artifact or kubectl stream.")
    event: str = Field(description="What happened at this step.")
    evidence_id: str = Field(description="Supporting evidence ID (e.g., E1).")


class RemediationStep(BaseModel):
    """Actionable remediation or verification step."""

    priority: Literal["immediate", "short_term", "preventive"]
    action: str = Field(description="Concrete fix or diagnostic action.")
    fix_command: str = Field(
        default="",
        description=(
            "Optional command that applies the fix and CHANGES the cluster "
            "(e.g. kubectl rollout undo, kubectl set image, kubectl apply). "
            "Never put such commands in verification_command."
        ),
    )
    verification_command: str = Field(
        default="",
        description=(
            "Optional READ-ONLY command to verify recovery (kubectl get, describe, "
            "logs, events, top, rollout status, rollout history). Must not change "
            "the cluster."
        ),
    )


class IncidentAnalysisReport(BaseModel):
    """Structured post-investigation analysis report with supporting evidence."""

    incident_summary: str = Field(
        description="Concise executive summary of what failed and its blast radius."
    )
    severity: Literal["critical", "high", "medium", "low", "unknown"]
    affected_resources: list[str] = Field(default_factory=list)
    primary_root_cause: RootCauseHypothesis
    alternative_hypotheses: list[RootCauseHypothesis] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    supporting_evidence: list[EvidenceItem] = Field(default_factory=list)
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
    data_gaps: list[DataGap] = Field(default_factory=list)
    evidence_sufficiency: Literal["sufficient", "partial", "insufficient"]
    related_past_incidents: list[str] = Field(
        default_factory=list,
        description=(
            "Copied from the findings: past incidents recalled from memory and "
            "whether today's evidence confirms the same cause."
        ),
    )
