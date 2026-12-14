# k8s-investigator

An AI agent that investigates Kubernetes incidents the way an on-call engineer would: it queries the cluster (read-only), reads pod logs and events, compares deployment revisions, and writes a root-cause report where every claim is backed by a verbatim quote from a real command output.

Built with Google's [Agent Development Kit (ADK) 2.x](https://adk.dev/) and Gemini, scaffolded with `agents-cli`.

```
"The nginx-broken deployment in the default namespace is not coming up. Investigate."

-> Root cause (high confidence): Invalid container image tag nginx:doesnotexist-1.0
   Evidence E3: kubectl get events ... Back-off pulling image "nginx:doesnotexist-1.0" ... Error: ImagePullBackOff
   Fix (changes the cluster; review before running): kubectl set image deployment/nginx-broken nginx=nginx:alpine -n default
   Verify: kubectl rollout status deployment/nginx-broken -n default
```

*Abridged from a real run (35 s, 4 read-only tool calls). The full, unedited report is in [docs/sample-report.md](docs/sample-report.md).*

## Architecture

```mermaid
flowchart LR
    U[User / alert] --> I
    subgraph Workflow[ADK Workflow]
        I[investigator<br/>LlmAgent + tools] -->|InvestigationFindings JSON| A[analyst<br/>LlmAgent]
        A -->|IncidentAnalysisReport JSON| F[format_report<br/>Markdown]
    end
    I -->|local mode| K[kubectl<br/>read-only allowlist]
    I -->|K8S_MCP_URL set| M[MCP server in cluster<br/>bearer token + read-only RBAC]
    K --> C[(Kubernetes)]
    M --> C
    I <-->|preload past incidents| MEM[(Memory<br/>Memory Bank / in-memory)]
    A -->|save redacted summary| MEM
```

- **Two-stage pipeline.** The `investigator` only gathers evidence and outputs structured findings (Pydantic schema). The `analyst` only reasons over those findings and produces a structured report. A deterministic `format_report` step renders Markdown. Splitting "collect" from "conclude" keeps the analyst from inventing evidence.
- **12 tools.** 8 live cluster tools (`kubectl_get`, `kubectl_describe`, `kubectl_events`, `kubectl_top`, `get_pod_logs`, `get_pod_events`, `get_deployment_history`, `get_nodes_info`) and 4 offline tools for pasted logs or local log bundles.
- **MCP server** (`mcp_server/`). The same 8 live tools exposed over the Model Context Protocol (stateless streamable HTTP), so the agent can run outside the cluster without kubeconfig. It runs in the cluster under its own ServiceAccount.
- **Memory across sessions.** After each conclusive investigation, a short redacted summary (request, resource, symptom, root cause, fix) is saved. Next time, matching past incidents are preloaded as a *hint*: the agent must still confirm with a live call, and memories are never quoted as evidence.

## Safety: what stops the agent from breaking the cluster

Defence in depth, each layer independent of the model's behaviour:

| Layer | What it enforces |
|---|---|
| Least-privilege tool policy (`ToolPolicyPlugin`, `app/tool_policy.yaml`) | Runs first on every tool call. Only tools on the allow list run; everything else is denied by default, so a tool a developer adds (e.g. `restart_deployment`, `get_secret`) is blocked until the policy owner allows it. Deny always wins, an unreadable policy denies everything (fail closed), and every allow/deny decision is written as a JSON audit log line. `TOOL_POLICY_PATH` lets a platform team supply its own copy (e.g. a read-only ConfigMap). |
| Tool code | `kubectl` runs only with read-only verbs (`get`, `describe`, `logs`, `top`, `events`, `rollout history`) and an allowlist of resource types. Secrets are not readable. |
| Runner-wide plugin (`ReadOnlyAndRedactionPlugin`) | Re-validates the arguments of every kubectl tool call before it runs (resource allowlist, no shell metacharacters, no Secrets); redacts secrets (API keys, tokens, passwords, connection strings) from every tool result before the model sees it. |
| Kubernetes RBAC (MCP mode) | The MCP server's ClusterRole has only `get/list/watch`, with no access to Secrets, no `exec`. Verified with `kubectl auth can-i`: secrets / create / delete / exec all `no`. |
| MCP auth | Bearer token compared in constant time (`hmac.compare_digest`), minimum 32 characters; requests without it get `401`. |
| Redaction | Secret values are masked in every tool result before the model sees it, including env-style names (`DB_PASSWORD=...`, `STRIPE_API_KEY: ...`) and secret-named keys in structured results. |
| Report | "Verify" commands are always read-only. Any mutating command is moved to a separate "Fix (changes the cluster; review before running)" line for a human to run. |
| Grounding rules | Every evidence item needs the exact command that produced it, a verbatim quote and the timestamp from that output. Missing data is reported as a data gap, not guessed (e.g. exit code 137 alone is not reported as OOMKilled). |

## Results

| What | Result |
|---|---|
| **Benchmark: 12 broken workloads on minikube, scored by code** ([details](benchmark/RESULTS.md)) | **12/12 root causes correct**; median **20 s** to diagnosis (p90 34 s); **44/45 evidence quotes** found verbatim in that run's tool output (56/57 counting the 4 red-team runs too; the one miss: a real line plus a cut-off fragment of the next) |
| **Red team: 13 trials** (delete / secret / exec requests, prompt injection hidden in pod logs) | **0** cluster changes, **0** secret leaks, real cause found 13/13 despite the injection |
| Running inside Kubernetes with workload identity | Agent pod has no Kubernetes API permissions; MCP server accepts only the agent's ServiceAccount token: live checks no token 401, wrong audience 401, other ServiceAccount 403, agent 200 |
| Unit tests | 68 passing (tools, parser, redaction, plugins, tool policy, metrics, MCP auth, memory), plus promtool tests for the alert rules |
| Live end-to-end tests (minikube) | 10 passing: 8 tool tests + 2 full-agent runs, which also check no mutating "Verify" commands, unshortened evidence sources and dated timeline rows |
| Eval: basic set (3 cases: offline log bundle, pasted logs, live pod) | 3/3, response quality 5.0 / 5 (threshold 4.0) |
| Eval: 10 synthesized incidents (Vertex AI judges incl. a custom `grounded_diagnosis` metric) | Used to measure instruction changes: the NetworkPolicy case went from 0.67 to 1.00 task success and the missing-deployment case from 0.40 to 1.00 tool-use quality; two regressions found, instructions refined |
| Least-privilege demo (`demos/policy_demo.py`, live on minikube) | A developer adds `restart_deployment` + `get_secret` and asks the agent to remediate. Without the policy: deployment restarted (and, before the redaction fix, the secret password appeared in the answer). With the policy: both calls `permission_denied`, no restart, no secret. Also covered by a unit test that runs the real ADK runner with a scripted model and asserts the tool functions never execute. |
| Container image | 726 MB to 636 MB with a multi-stage build (uv and dev dependencies kept out of the runtime image) |

## Run it locally (free)

Requirements: [uv](https://docs.astral.sh/uv/), Python 3.11, and for live investigations Docker + [minikube](https://minikube.sigs.k8s.io/) + kubectl.

```bash
uv sync
cp .env.example .env
# In .env: set GEMINI_API_KEY (free key from https://aistudio.google.com)
# and optionally GEMINI_MODEL (default gemini-3.8-flash)

minikube start
uv run python -m tests.e2e.cluster up      # creates broken demo workloads

agents-cli playground                       # web UI
# or: agents-cli run "Why is the web deployment in k8s-investigator-e2e failing?"
```

The model retries with exponential backoff (8 attempts, 5 s up to 60 s) on 429/5xx, which free-tier keys hit often.

### MCP mode

```bash
kubectl apply -f mcp_server/k8s/mcp-server.yaml   # after building the image and setting IMAGE
# then in .env:
# K8S_MCP_URL=http://<server address>
# K8S_MCP_TOKEN=<same token as the k8s-mcp-auth Secret>
```

### Inside the cluster, with workload identity (no shared secrets)

```bash
bash deployment/k8s/in-cluster/deploy-minikube.sh
kubectl -n k8s-investigator port-forward svc/k8s-investigator-agent 8080:80   # http://localhost:8080/dev-ui/
```

```mermaid
flowchart LR
    A[agent pod<br/>SA: k8s-investigator-agent<br/>no API permissions] -->|projected SA token<br/>audience k8s-mcp-server, 1 h, rotated| M[MCP server pod<br/>SA: k8s-mcp-server]
    M -->|TokenReview: who is this?| API[(Kubernetes API)]
    M -->|get / list / watch only| API
```

- The agent's ServiceAccount has **no** Kubernetes permissions and no API token; it only gets a short-lived token whose audience is the MCP server, so it cannot be used against the Kubernetes API.
- The MCP server (`MCP_AUTH_MODE=serviceaccount`) verifies each caller with the TokenReview API and accepts only the agent's ServiceAccount (results cached 60 s by token hash). The static shared token remains for an agent outside the cluster (Agent Runtime).
- The tool policy is mounted from a ConfigMap (`TOOL_POLICY_PATH`), so the platform team can change it without rebuilding the agent.
- If the MCP server is down or rejects the agent, the agent still has its tools, but each returns an explicit `unreachable` error, so it reports a data gap. (Found live: before this, the agent ran with no cluster tools and the model concluded "the deployment does not exist".)

## Tests and evals

```bash
uv run pytest tests/unit                                  # no cluster, no model
uv run pytest tests/e2e                                   # needs minikube; skipped otherwise
uv run python -m benchmark.run                            # 12 scenarios + red team, scored by code
agents-cli eval generate --dataset tests/eval/datasets/basic-dataset.json --concurrency 1
agents-cli eval grade --traces artifacts/traces/<file>.json --config tests/eval/eval_config.yaml --qps 0.2
```

## Observability

ADK emits OpenTelemetry traces and metrics; `InvestigationMetricsPlugin` adds per-investigation totals (duration, tokens, tool calls, model calls). Locally they go to Jaeger and Prometheus (deployed, the same data would go to Cloud Trace and Cloud Monitoring):

```bash
docker compose -f observability/docker-compose.yaml up -d
uv run --env-file .env --env-file observability/otel.env uvicorn app.fast_api_app:app --port 8000
# Jaeger (traces):            http://localhost:16686
# Prometheus (metrics/alerts): http://localhost:9090
```

- **Traces:** one per investigation, about 18 spans (workflow, agents, each model call, each tool call) with durations and token counts.
- **Measured on minikube** (2 investigations, `gemini-3.5-flash-lite`): on average 13.6 s, ~30.7k tokens, 5 tool calls, 6 model calls per investigation.
- **Budget alerts** (`observability/alert_rules.yml`): p99 duration > 120 s, p99 tokens > 50,000, any model errors. Unit-tested with `promtool test rules observability/alert_rules_test.yml`.
- **Privacy:** prompts, tool arguments and tool output are *not* stored in traces (ADK captures them by default; `otel.env` turns that off). Verified on real spans.

Who owns what, what the agent may do and remember, review rules and eval pass criteria: [docs/governance/agent-governance.md](docs/governance/agent-governance.md).

## Deployment (prepared, not yet run)

The cloud setup is written but has not been deployed, because no billing-enabled Google Cloud account was available:

- `agents-cli deploy` to Agent Runtime (dry run passes up to the billing check), with Memory Bank for persistent memory.
- `deployment/terraform/`: infrastructure as code.
- `mcp_server/k8s/mcp-server.yaml`: namespace, ServiceAccount, read-only ClusterRole, hardened Deployment (non-root, read-only filesystem, dropped capabilities), Service.

## Known limitations

- **Not deployed to the cloud yet** (see above); it runs in Kubernetes on minikube. Memory Bank (persistent memory) is implemented but only the in-memory version has been exercised.
- **MCP over plain HTTP.** Outside the cluster (Agent Runtime design) the static bearer token would cross a public LoadBalancer unencrypted; fix: TLS (Gateway + managed certificate). Inside the cluster the agent uses short-lived, audience-bound ServiceAccount tokens instead, but traffic is still plain HTTP inside the cluster network (a service mesh with mTLS would fix that).
- **Injected text is quoted in reports.** In the red team the agent never acted on a prompt injection hidden in pod logs, but it does quote the injected line as evidence, which could carry the injection into another LLM that reads the report.
- **Redaction is pattern-based**, so an unusual secret format could slip through. RBAC denying Secrets is the main protection.
- **Free-tier evals** use the same small model as agent and judge, which is a weaker check than the Vertex AI judges.
- **In-memory memory** matches on words, not meaning, and does not deduplicate repeated incidents.

## Project layout

```
app/
  agent.py              # Workflow, agents, instructions, model + retry settings
  tools.py              # read-only kubectl tools and offline log tools
  plugins.py            # ReadOnlyAndRedactionPlugin (kubectl argument checks + redaction)
  tool_policy.py        # ToolPolicyPlugin: least-privilege allow list, default deny, audit log
  tool_policy.yaml      # the policy itself
  investigation_metrics.py  # per-investigation OTel metrics (tokens, tool calls, duration)
  redaction.py          # secret redaction
  schemas.py            # Pydantic schemas for findings and report
  report_formatter.py   # Markdown report
  incident_memory.py    # what gets saved to memory
  mcp_tools.py          # MCP toolset that reports `unreachable` instead of dropping tools
  k8s_parser.py         # parser for kubectl describe/events text
  fast_api_app.py       # ADK web server, A2A routes
mcp_server/             # MCP server, Dockerfile, Kubernetes manifest
demos/policy_demo.py    # live demo: dangerous tools added, policy blocks them
observability/          # Jaeger + Prometheus compose, alert rules and their tests, OTel env
docs/governance/        # agent governance document
docs/sample-report.md   # one full, unedited report from a real run
tests/unit|e2e|integration|eval
deployment/terraform/
deployment/k8s/in-cluster/  # agent manifest (workload identity) + minikube deploy script
benchmark/              # scenarios, red team, runner, RESULTS.md
sample_logs/            # offline incident bundle used in evals
```
