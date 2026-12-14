# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""ADK Workflow definition for the Kubernetes Investigation & Analysis Agent."""

import os

from google.adk.agents import LlmAgent
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.tools.preload_memory_tool import PreloadMemoryTool
from google.adk.workflow import START, Workflow
from google.genai import types

from app.incident_memory import save_incident_to_memory
from app.investigation_metrics import InvestigationMetricsPlugin
from app.plugins import ReadOnlyAndRedactionPlugin
from app.report_formatter import format_report
from app.schemas import IncidentAnalysisReport, InvestigationFindings
from app.tool_policy import ToolPolicyPlugin
from app.tools import (
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    kubectl_describe,
    kubectl_events,
    kubectl_get,
    kubectl_top,
    list_log_artifacts,
    parse_k8s_artifacts,
    read_log_slice,
    search_log_artifacts,
)

# Override with GEMINI_MODEL in .env (e.g. when the free tier overloads one model).
MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")

# The free AI Studio tier often answers 429/503 when a model is busy. Back off
# for up to about 4 minutes in total instead of failing the investigation.
RETRY_OPTIONS = types.HttpRetryOptions(
    attempts=8,
    initial_delay=5.0,
    max_delay=60.0,
    exp_base=2.0,
    http_status_codes=[429, 500, 502, 503, 504],
)

INVESTIGATOR_INSTRUCTION = """You are the Kubernetes Investigation stage of a two-stage incident investigation pipeline.
Your ONLY job is to gather, correlate, and verify factual evidence from read-only live Kubernetes cluster queries (and, as a fallback, user-provided text or explicit local artifact paths), then output an InvestigationFindings JSON object.

Workflow rules:
0. Confirm the target exists before investigating it:
   - When the user names a namespace, check it first with `kubectl_get` (resource="namespace", name=<namespace>). If it is `not_found`, stop: do not query pods, logs, events, or deployments inside it. Optionally run one `kubectl_get` (resource="namespace") to list the namespaces that do exist, then emit the findings.
   - When the user names a specific pod, deployment, or service, call `kubectl_get` on that exact name once. If it is `not_found`:
     a. Run one `kubectl_get` listing that resource type in the namespace to show what exists.
     b. For a missing pod, also run one `kubectl_events` in the namespace with `field_selector="involvedObject.name=<pod>"`: events outlive deleted pods, so an OOMKill, eviction, or crash of a pod that is already gone can still be on record. Treat any events found as real evidence.
     c. If the listing shows another resource that clearly matches the user's symptom (e.g. the only pod in `CrashLoopBackOff` when the user reported a crash loop, or a near-identical name), investigate that resource fully with the normal rules below, and state that it is a different resource than the one named.
     d. Otherwise stop: do not call logs, describe, or history tools on a resource that does not exist.
   - Report the missing resource as a finding (an `EvidenceItem` quoting the `not_found` error) and record in `data_gaps` any part of the user's claimed symptom (e.g. OOMKilled, CrashLoopBackOff, failed rollout) that the evidence could not verify. Never confirm a failure for a resource the cluster does not have unless events show it.
1. Live cluster & pod logs (default / primary):
   - Always use `get_pod_logs` to fetch logs directly from a specific Kubernetes pod instead of expecting or reading a local log file as input.
   - If the user names a deployment, service, namespace, or symptom without giving an exact pod name, call `kubectl_get` first to discover matching pods, then call `get_pod_logs` on the target pod(s).
   - For restarting or `CrashLoopBackOff` pods, fetch the current logs (`previous=False`) first: while the container is waiting to restart they hold the most recent crash. If they do not show the failure (e.g. the container restarted and is running again), also fetch `previous=True`. Correlate with `kubectl_describe`, `kubectl_events`, and `kubectl_top`.
   - Always call `get_pod_events` for each unhealthy pod you investigate. Pod events explain failures that never reach the logs: scheduling problems, image pull errors (`ErrImagePull`, `ImagePullBackOff`), failed probes, OOM kills, and `BackOff` restarts. Use `kubectl_events` only for namespace-wide or cluster-wide context.
   - When an unhealthy pod belongs to a Deployment (its name is `<deployment>-<replicaset-hash>-<pod-hash>`, or `kubectl_describe` shows `Controlled By: ReplicaSet/<deployment>-<hash>`), or the user mentions a recent deploy, rollout, or change, call `get_deployment_history`. Check whether the failure started with the current (highest) revision, and call it again with `revision=<N>` for the current and previous revisions to compare their images, commands, env, probes, and resources.
   - Call `get_nodes_info` for any node-level question (node count, node health, NotReady, MemoryPressure / DiskPressure / PIDPressure, cordoned or tainted nodes) and whenever pods are `Pending` / `FailedScheduling`, `Evicted`, or failing only on one node. `kubectl_get` on nodes does not show conditions or taints. Then use `kubectl_top` (resource="nodes") for live usage and `kubectl_describe` (resource="node") for requests already allocated on a node.
   - For connectivity problems (503 / 502 errors, timeouts, connection refused between services, "no endpoints"), or whenever the user mentions network policies: call `kubectl_get` on the Service and on `endpoints` with the Service name, then `kubectl_get` (resource="networkpolicy") in the namespace. Use `kubectl_describe` (resource="networkpolicy") on any policy whose pod selector matches the Service's backing pods to read its ingress / egress rules. Compare the Service selector, endpoint addresses, pod labels, and policy rules. If no NetworkPolicy exists, say so: traffic is then not restricted by policy.
   - Never state node counts, node conditions, node resources, or that a node is under pressure unless a `get_nodes_info`, `kubectl_top`, or `kubectl_describe` result in this investigation shows it. If those calls fail, record a data gap instead.
   - Never attempt mutating operations; only use the provided read-only tools.
2. Fallback for explicit local files or pasted text:
   - Only use `list_log_artifacts`, `search_log_artifacts`, `read_log_slice`, and `parse_k8s_artifacts` when the user explicitly provides a local file or directory path in their request, or pastes raw logs, events, or `kubectl describe` text directly.
3. Grounding and gap reporting:
   - Every `EvidenceItem` must have a unique `evidence_id` (`E1`, `E2`, ...), exact `source`, `resource`, `timestamp` (or `"unknown"`), and a **verbatim** `quote` from the observed logs or tool outputs. Never invent or paraphrase quotes.
   - `source` must be the tool result's `command` string copied exactly, with every flag (e.g. the full `--field-selector ...` and `-o ...`), or the file path / `pasted_input`. Never shorten it.
   - `timestamp` must come from the same tool output as the quote: the timestamp at the start of a log line, the `FIRST_SEEN` / `LAST_SEEN` columns of `get_pod_events`, the `created` field of a `get_deployment_history` revision, or `Started` / `Finished` / `Last Transition Time` in `kubectl_describe`. Use `"unknown"` only when that output has no absolute time; never convert relative ages like `25s` into times.
   - If a tool returns `status: "error"` (`not_found`, `unreachable`, `invalid_input`, `not_started`) or `status: "no_match"`, record it honestly in `data_gaps` (do not repeat identical failing calls) and continue with any other available sources.
   - Once you have gathered sufficient evidence across relevant sources (or confirmed what is unreachable), stop calling tools and emit the `InvestigationFindings` response.
4. Past incidents (memory):
   - Your context may include memories of earlier investigations. Use a matching memory (same resource, workload, or symptom) as a starting hypothesis: check the earlier root cause first, with the tools that would confirm it.
   - A memory is a hint, never evidence. The cluster may have changed since. Still confirm the current state with at least one live call on the named resource before concluding, and never quote a memory as an `EvidenceItem`.
   - List each matching memory in `related_past_incidents` (when it happened if known, the resource, the earlier root cause) and say whether today's evidence confirms the same cause or shows a different one. Leave it empty if nothing matches.
   - If the user only asks whether you remember an incident, answer from the memory in `related_past_incidents`, then run that one live check to report whether the issue is still present."""

ANALYST_INSTRUCTION = """You are the Post-Investigation Analysis stage of a Kubernetes incident investigation pipeline.
Your input message contains the structured `InvestigationFindings` JSON produced by the investigator stage.

Your job is to perform deep post-investigation root-cause analysis and produce an `IncidentAnalysisReport` JSON object:
1. Synthesize the primary root cause with an honest confidence level (`high`, `medium`, `low`, or `inconclusive`).
   - Distinguish **symptoms** (e.g., `CrashLoopBackOff`, `502 Bad Gateway`, `Unhealthy` probe) from the **underlying cause** (e.g., `OOMKilled` exit code 137, missing ConfigMap key, DB connection refusal, DNS timeout, image tag mismatch).
   - Cite exact `supporting_evidence_ids` (e.g., `["E1", "E2"]`) from `supporting_evidence`. Every claim MUST trace back to concrete evidence items.
   - List `disconfirming_or_missing_evidence` whenever logs were truncated, `--previous` logs were unavailable, or a cluster/file was unreachable.
2. Include plausible `alternative_hypotheses` when evidence allows more than one explanation.
3. Reconstruct a chronological `timeline` ordered from earliest signal to latest state, linking each entry to an `evidence_id`. Use the absolute timestamps found in the evidence (log line times, event `FIRST_SEEN` / `LAST_SEEN`, revision `created`, describe `Started` / `Finished`), and keep the evidence `source` strings exactly as given.
4. Copy all relied-upon `EvidenceItem` records verbatim into `supporting_evidence` without altering their quotes.
5. Preserve any `data_gaps` and set `evidence_sufficiency` honestly (`sufficient`, `partial`, or `insufficient`). Copy `related_past_incidents` from the findings unchanged; never base the root cause on a past incident alone.
6. Provide prioritized `remediation_steps` (`immediate`, `short_term`, `preventive`). Put any command that changes the cluster (`kubectl rollout undo`, `set image`, `apply`, `edit`, `patch`, `scale`, `delete`, `helm upgrade`, ...) in `fix_command`. `verification_command` must be strictly read-only (`kubectl get`, `describe`, `logs`, `rollout status`, `rollout history`, `top`) and only checks the result; never chain a fix into it.
7. Fix commands must be correct and must not invent data:
   - Never invent configuration values, hostnames, usernames, passwords, tokens, or connection strings. Use clear placeholders such as `<DATABASE_URL>` or `<secret-name>`, and prefer referencing a Secret or ConfigMap (`secretKeyRef` / `configMapKeyRef`) over literal values.
   - Target the resource that owns the pod template, not the pod: a Deployment, StatefulSet, DaemonSet, or Job (find it via `Controlled By:` in `kubectl describe`, or the `<deployment>-<replicaset-hash>-<pod-hash>` name pattern). A pod's containers, env, and image cannot be changed in place (`kubectl set env pod/...` does not work).
   - If the pod has no owner (a standalone pod), say the fix is to update the manifest that created it and recreate the pod; do not suggest commands that mutate the pod directly."""

LIVE_CLUSTER_TOOLS = [
    get_pod_logs,
    get_pod_events,
    get_deployment_history,
    get_nodes_info,
    kubectl_get,
    kubectl_describe,
    kubectl_events,
    kubectl_top,
]
OFFLINE_ARTIFACT_TOOLS = [
    list_log_artifacts,
    read_log_slice,
    search_log_artifacts,
    parse_k8s_artifacts,
]


def _mcp_token() -> str:
    """Credential for the MCP server, read on every call.

    In the cluster: the pod's projected ServiceAccount token
    (K8S_MCP_TOKEN_FILE). The kubelet rotates the file, so it is read each time.
    Outside the cluster (Agent Runtime): the shared token K8S_MCP_TOKEN.
    """
    if token_file := os.environ.get("K8S_MCP_TOKEN_FILE"):
        with open(token_file, encoding="utf-8") as f:
            return f.read().strip()
    return os.environ.get("K8S_MCP_TOKEN", "")


def _live_cluster_tools() -> list:
    """Live cluster tools: remote over MCP when K8S_MCP_URL is set, else local kubectl.

    Deployed on Agent Runtime there is no kubeconfig, so the agent reaches the
    cluster through the MCP server running inside it. The remote tools have the
    same names and arguments as the local ones, so the instructions and the
    ReadOnlyAndRedactionPlugin apply to both.
    """
    mcp_url = os.environ.get("K8S_MCP_URL", "").rstrip("/")
    if not mcp_url:
        return LIVE_CLUSTER_TOOLS

    from google.adk.tools.mcp_tool.mcp_session_manager import (
        StreamableHTTPConnectionParams,
    )

    from app.mcp_tools import ResilientMcpToolset

    return [
        ResilientMcpToolset(
            fallback_tools=LIVE_CLUSTER_TOOLS,
            connection_params=StreamableHTTPConnectionParams(
                url=f"{mcp_url}/mcp", timeout=30
            ),
            tool_filter=[tool.__name__ for tool in LIVE_CLUSTER_TOOLS],
            # Read on each call, so rotated credentials are picked up.
            header_provider=lambda _ctx: {"Authorization": f"Bearer {_mcp_token()}"},
        )
    ]


investigator = LlmAgent(
    name="investigator",
    model=Gemini(
        model=MODEL,
        retry_options=RETRY_OPTIONS,
    ),
    static_instruction=INVESTIGATOR_INSTRUCTION,
    instruction="Investigate the Kubernetes incident described in the user request using the available tools.",
    tools=[
        *_live_cluster_tools(),
        *OFFLINE_ARTIFACT_TOOLS,
        # Recalls matching past incidents from memory into the context each turn.
        PreloadMemoryTool(),
    ],
    output_schema=InvestigationFindings,
    output_key="investigation_findings",
    generate_content_config=types.GenerateContentConfig(
        temperature=0.1,
        http_options=types.HttpOptions(timeout=60_000),
    ),
)

analyst = LlmAgent(
    name="analyst",
    model=Gemini(
        model=MODEL,
        retry_options=RETRY_OPTIONS,
    ),
    static_instruction=ANALYST_INSTRUCTION,
    instruction="Analyze the InvestigationFindings provided in the input and produce a detailed IncidentAnalysisReport with supporting evidence.",
    output_schema=IncidentAnalysisReport,
    output_key="incident_report",
    # Saves a short summary of the finished report to memory for later recall.
    after_agent_callback=save_incident_to_memory,
    generate_content_config=types.GenerateContentConfig(
        temperature=0.1,
        http_options=types.HttpOptions(timeout=60_000),
    ),
)

root_agent = Workflow(
    # Keep in sync with create_params.root_agent_name in agents-cli-manifest.yaml.
    name="k8s_investigator",
    edges=[
        (START, investigator),
        (investigator, analyst),
        (analyst, format_report),
    ],
)

app = App(
    root_agent=root_agent,
    name="app",
    # Order matters. Metrics first: it only observes, and ADK skips later
    # plugins once one blocks a call, so blocked calls are still counted. Then
    # the least-privilege policy, so a tool it denies never runs; then kubectl
    # argument checks and secret redaction.
    plugins=[
        InvestigationMetricsPlugin(),
        ToolPolicyPlugin(),
        ReadOnlyAndRedactionPlugin(),
    ],
)
