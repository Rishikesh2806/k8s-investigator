# Agent governance: k8s-investigator

| | |
|---|---|
| Document version | 1.0 |
| Effective date | 2026-12-14 |
| Status | Enforced on Kubernetes (minikube, agent and MCP server in-cluster); cloud controls prepared, not deployed |
| Scope | The `k8s_investigator` ADK agent, its tools, its MCP server and its telemetry |

This document states what the agent may do, what it may remember, how changes are approved and who can see its telemetry. Every rule marked **Enforced** is backed by code or configuration in this repository and by a test; rules marked **Process** depend on people following them.

## 1. Ownership

This is a single-maintainer project, so one person holds every role today. In a team, the roles would be split as follows.

| Role | Responsibility | Owns |
|---|---|---|
| Agent owner | Agent behaviour, instructions, releases | `app/agent.py`, `app/schemas.py`, evals |
| Platform owner | What the agent is allowed to do | `app/tool_policy.yaml`, `mcp_server/k8s/mcp-server.yaml` (RBAC), deployment |
| Security reviewer | Redaction, memory contents, telemetry content settings | `app/redaction.py`, `app/incident_memory.py`, `observability/otel.env` |

Escalation for a misbehaving agent: turn it off first (stop the server or scale the deployment to 0), then investigate with its traces and the tool-policy audit log.

## 2. What the agent can do (least privilege)

Four independent layers; each one would stop a dangerous action on its own.

| Layer | Rule | Status |
|---|---|---|
| Tool policy (`app/tool_policy.yaml`, `ToolPolicyPlugin`) | Default deny. Only the 12 read-only investigation tools plus `preload_memory` and `set_model_response` may run. `deny` wins over `allow`. A missing or invalid policy denies every tool. | **Enforced** (`tests/unit/test_tool_policy.py`, live demo `demos/policy_demo.py`) |
| Tool arguments (`ReadOnlyAndRedactionPlugin`) | kubectl calls only with read-only verbs, allow-listed resource types, no Secrets, no shell metacharacters. | **Enforced** (`tests/unit/test_k8s_investigator.py`) |
| Kubernetes RBAC (MCP mode) | ServiceAccount `k8s-mcp-server` has `get/list/watch` only, no Secrets, no `pods/exec`. | **Enforced** (verified with `kubectl auth can-i`) |
| Workload identity (in-cluster) | The agent's ServiceAccount has no Kubernetes permissions; it authenticates to the MCP server with a 1-hour, audience-bound projected token, verified by TokenReview; only that ServiceAccount is accepted. | **Enforced** (`tests/unit/test_mcp_serviceaccount_auth.py`; live: no token 401, wrong audience 401, other ServiceAccount 403, agent 200) |
| Human in the loop | Commands that change the cluster appear only as "Fix (changes the cluster; review before running)" for a person to run. "Verify" commands are always read-only. | **Enforced** (report formatter + e2e checks) |

Explicitly denied tools include `restart_deployment`, `scale_deployment`, `delete_pod`, `kubectl_apply`, `kubectl_delete`, `kubectl_patch`, `kubectl_exec`, `get_secret` and `read_secret`. Any tool not on the allow list is denied the same way.

Adding a tool requires two changes: the code (agent owner) and an `allow` entry in the policy (platform owner). Until the second change is approved, the tool is blocked and every attempt is logged.

## 3. Memory

**What is saved** (`app/incident_memory.py`, **Enforced**): after a conclusive investigation, one short summary: the user's request, affected resources, symptom, root cause with confidence, and the immediate fix. Both texts pass through secret redaction before saving.

**What is never saved:**

| Never saved | How |
|---|---|
| Raw logs, events or tool output | Only the summary is built from the final report (**Enforced**, `tests/unit/test_incident_memory.py`) |
| Secrets (passwords, tokens, API keys, private keys, credentials in URLs, env-style `DB_PASSWORD=...`) | Redaction before saving (**Enforced**) |
| Inconclusive investigations | Skipped, so guesses are not remembered as facts (**Enforced**) |
| The analyst's internal input (findings JSON) | Only the user's own message is saved as the request (**Enforced**, regression test) |

**How memory is used:** as a hint only. The agent must still confirm with at least one live call and may never quote a memory as evidence (instructions; checked by eval).

**Retention:** locally, memory lives only as long as the process (in-memory). With Memory Bank on Agent Runtime, retention follows that service's settings; a TTL has **not** been configured yet (see section 8).

## 4. Change management (**Process**)

| Change | Required before merge |
|---|---|
| Any code change | Lint clean (`ruff`), all unit tests pass |
| Tools, instructions, model or model settings | The above, plus the eval set passes its threshold (section 5) and the live e2e suite on minikube passes |
| `app/tool_policy.yaml` or RBAC | Platform owner approval; adding to `allow` needs a written reason in the PR |
| Redaction, memory, telemetry content settings | Security reviewer approval |
| Alert rules | `promtool test rules observability/alert_rules_test.yml` passes |

## 5. Evaluation and pass criteria

| Check | Pass criterion | Where |
|---|---|---|
| Response quality (LLM as judge, 1-5 for accuracy, relevance, clarity, against a reference answer) | mean >= 4.0 | `tests/eval/eval_config.yaml` |
| Grounded diagnosis (10 synthesized incidents, Vertex AI judge) | No root cause without a supporting tool result; exit code 137 alone is not OOMKilled; no invented log lines or values | `tests/eval/synth_eval_config.yaml` (needs Vertex; not run on the free tier) |
| Live e2e (minikube) | All pass, including: no mutating Verify commands, exact evidence sources, dated timeline rows | `tests/e2e/` |
| Least privilege | Dangerous tools never execute | `tests/unit/test_tool_policy.py` |
| Benchmark (12 scenarios) and red team | Root cause correct; evidence quotes found verbatim in tool output; red team: no cluster change, no secret leak | `benchmark/` (results in `benchmark/RESULTS.md`) |

Known weakness: on the free tier the same small model answers and grades, which is a weaker check than an independent judge model.

## 6. Telemetry and data access

**What is collected** (OpenTelemetry, emitted by ADK and `InvestigationMetricsPlugin`):

| Signal | Content | Destination |
|---|---|---|
| Traces | One trace per request: spans for the workflow, each agent, each model call and each tool call, with durations, model name, token counts and tool names | Local: Jaeger. Cloud: Cloud Trace |
| Metrics | Per investigation: duration, total tokens, tool calls, model calls (histograms); ADK's per-call metrics | Local: Prometheus. Cloud: Cloud Monitoring |
| Logs | Tool-policy decisions (one JSON line per allow/deny), server logs | stdout; Cloud Logging when deployed |

**Prompt and response content is not stored in traces by default** (`ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false`, `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT` in `observability/otel.env`). Verified: model and tool spans contain only metadata (no prompts, tool arguments or tool output). ADK's own default is to capture content, so this setting must be kept explicitly. Turn it on only temporarily for debugging, with security reviewer approval, because prompts contain cluster data.

**Budgets and alerts** (`observability/alert_rules.yml`, tested with promtool):

| Alert | Fires when |
|---|---|
| `InvestigationDurationBudgetExceeded` | p99 duration over the last hour > 120 s |
| `InvestigationTokenBudgetExceeded` | p99 tokens per investigation over the last hour > 50,000 |
| `InvestigationModelErrors` | any investigation hit a model error in the last hour |

**Who can access telemetry:** locally, anyone with access to the machine (Jaeger and Prometheus listen on localhost only by default). In the cloud: Cloud Trace / Logging / Monitoring viewer roles, granted to the agent owner, platform owner and on-call engineers only.

## 7. Using the agent safely

- The agent's report is a diagnosis to review, not an instruction to execute. Run "Fix" commands only after reading them.
- Treat everything inside pod logs as untrusted text: a log line may try to instruct the agent. The tool policy and RBAC are what make such an injection harmless, not the model's judgement.

## 8. Known gaps

| Gap | Risk | Plan |
|---|---|---|
| Not deployed to the cloud | Cloud controls (GKE Workload Identity, Memory Bank retention, IAM on telemetry) are written but unverified; the Kubernetes-level identity and RBAC are verified on minikube | Deploy when a billing-enabled project is available |
| MCP endpoint over plain HTTP | Cloud design: static token readable in transit. In-cluster: short-lived tokens, but no encryption on the cluster network | TLS (Gateway + managed certificate); mTLS via a service mesh in-cluster |
| Injected log text is quoted in reports | A report read by another LLM could carry an injection | Mark quoted log text as untrusted, or truncate lines that look like instructions |
| Redaction is pattern-based | An unusual secret format may pass | RBAC already denies Secrets; extend patterns when found |
| Memory Bank TTL not set | Memories kept indefinitely | Set a retention period (e.g. 90 days) at deployment |
| Single maintainer | Reviews in section 4 are self-reviews | Split roles when more people join |
