# Progress Checkpoint — `k8s-investigator`

**Status**: Local prototype complete and verified (unit tests, smoke run, and `agents-cli eval run` passing).

## Completed
- Approved specification saved in `.agents-cli-spec.md`.
- Scaffolded `adk_python` project in the project directory with `agents-cli-manifest.yaml` and `.venv` installed (`google-adk==2.16.0`).
- Implemented ADK 2.x `Workflow` (`START -> investigator -> analyst -> format_report`) in `app/agent.py`.
- Implemented offline log/artifact tools and strictly read-only `kubectl` tools in `app/tools.py`, K8s artifact parser in `app/k8s_parser.py`, secret redaction in `app/redaction.py`, runner-wide `ReadOnlyAndRedactionPlugin` in `app/plugins.py`, Pydantic schemas in `app/schemas.py`, and Markdown report formatter in `app/report_formatter.py`.
- Added sample multi-source incident bundle in `sample_logs/`.
- Verified:
  - `uv run pytest tests/unit -v`: 7 passed, 0 failed.
  - `uv run python -c "import app.fast_api_app; print('fast_api_app OK')"`: passed.
  - `agents-cli run "Investigate the Kubernetes incident logs in ./sample_logs..."`: passed.
  - `agents-cli eval run`: 2/2 cases passed (`mean_score: 5.0000 >= 4.00`).

## Pending / Next When Resuming
- Test live read-only cluster queries once `kubectl` is installed on `PATH` and `kubeconfig` is connected.
- Expand `tests/eval/datasets/basic-dataset.json` with additional real-world incident cases if desired.
- Optional: initialize git repository (`git init`) or add a cloud deployment target (`agents-cli scaffold enhance` / `google-agents-cli-deploy`).

## 2026-12-08: pod events, deployment history, live e2e tests
- Added `get_pod_events` (events for one pod) and `get_deployment_history` (`kubectl rollout history` + per-revision ReplicaSet/image table) in `app/tools.py`, wired into `investigator` with instructions on when to use them.
- `get_pod_logs` now returns `error_type: "not_started"` (not `unreachable`) when the container never started, pointing the agent to `get_pod_events`.
- Added live e2e suite in `tests/e2e/` (needs `minikube start`; skipped if no cluster). `uv run python -m tests.e2e.cluster up|down` creates/removes the scenarios in namespace `k8s-investigator-e2e` for manual runs.
- Verified: lint clean; `tests/unit` 10 passed; `tests/e2e` 10 passed (8 tool, 2 full-agent); `tests/integration` 4 passed (run with `uv run --env-file .env pytest tests/integration`).
- Not run: `agents-cli eval run`.
- Follow-up fix: `kubectl logs --previous` exits 0 with "unable to retrieve container logs ..." once the kubelet has removed the older container (it keeps only the newest dead one); `get_pod_logs` now returns `not_found` for this instead of a fake success. The investigator now fetches current logs first and uses `previous=True` only if they don't show the failure. `tests/e2e` 10 passed, `tests/unit` 11 passed.

## 2026-12-09: report quality fixes
- "Verify" lines are always read-only: new `RemediationStep.fix_command`, and `format_report` moves any mutating kubectl/helm command out of `verification_command` into a "Fix (changes the cluster)" line.
- `get_pod_events` returns absolute `FIRST_SEEN`/`LAST_SEEN` timestamps; investigator/analyst instructed to use exact tool `command` strings as evidence sources and real timestamps in the timeline.
- e2e agent tests now also check: no mutating Verify commands, unshortened event sources, at least half of timeline rows dated.
- Verified: lint clean; `tests/unit` 14 passed; `tests/e2e` 10 passed.
- Analyst now never invents config values/credentials (uses placeholders and Secret/ConfigMap refs) and targets the pod's owning controller, or "update manifest and recreate" for standalone pods; e2e checks for `[REDACTED` and in-place pod edits in remediation. `tests/e2e` 10 passed.

## 2026-12-11: eval baseline, eval compare, deployment prep
- Eval lecture: added `get_nodes_info`; eval set `tests/eval/datasets/synthesized-10-incidents.json` graded with `tests/eval/synth_eval_config.yaml` (includes `grounded_diagnosis` judge).
- Changes measured: NetworkPolicies added to the kubectl allowlist (`networkpolicy`/`networkpolicies`/`netpol`); investigator rule 0 "confirm the target exists first" plus a connectivity/NetworkPolicy step.
- Compare (baseline regrade `artifacts/compare/baseline/` vs `artifacts/compare/candidate/`): networkpolicy case task 0.67->1.00, missing-deployment case tool 0.40->1.00; regressions on `crashloop_named_pod_missing` and `oomkilled_claimed_missing_pod`. Rule 0 then refined (check events for missing pods, investigate an obvious matching pod). Round 2 NOT run: billing disabled on the GCP project (403).
- Dockerfile is now multi-stage (uv and dev deps out of the runtime image) + `.dockerignore`: 726 MB -> 636 MB, both images verified to serve `/list-apps`. pyarrow (166 MB) comes from the unused `google-adk[bigquery-analytics]` extra.
- Deployment target set to `agent_runtime` (`scaffold enhance`); `agents-cli deploy --dry-run` passes except the billing 403. Nothing deployed yet.
- Next: fix billing, rerun eval round 2, then deploy Agent Runtime -> Cloud Run (VPC/NAT/CIDR allowlist) -> GKE (Terraform, Workload Identity; add kubectl + read-only RBAC so the agent can investigate its own cluster).

## 2026-12-13: MCP server + Memory Bank (lecture day 6), code done, cloud blocked
- Decisions: full cloud then teardown (Agent Runtime + small zonal GKE); MCP via public LB + bearer token (Secret Manager -> agent env `K8S_MCP_TOKEN`, K8s Secret `k8s-mcp-auth` -> server); observability = basic (Trace + Logging). Dropped `bigquery-analytics` extra (pyarrow gone), added `mcp` extra.
- `mcp_server/`: MCPServer (mcp 2.x) exposing the 8 live read-only tools, stateless JSON streamable HTTP, `BearerTokenMiddleware` (hmac compare, token >= 32 chars, `/healthz` open); `Dockerfile` (kubectl with sha256 check, no ADK); `k8s/mcp-server.yaml` (namespace, SA, read-only ClusterRole without secrets/exec, hardened Deployment, LoadBalancer Service; image placeholder `IMAGE`).
- Agent: `K8S_MCP_URL` set -> `McpToolset` (same tool names, so plugin + instructions apply), else local kubectl. `PreloadMemoryTool` on investigator; memory is a hint, always one live check; new `related_past_incidents` field rendered as "Seen Before (from memory)".
- `app/incident_memory.py`: analyst `after_agent_callback` saves only a redacted summary (request + resource/symptom/root cause/fix), skips inconclusive, never fails the run. `services.get_memory_service()` (Memory Bank from `GOOGLE_CLOUD_AGENT_ENGINE_ID` or `MEMORY_AGENT_ENGINE_ID`, else in-memory) wired into ADK web, A2A runner and AdkApp.
- Verified: lint clean; `tests/unit` 30 passed (new: MCP auth/tool list, memory save, tool selection). MCP server in minikube: no-token 401, nodes/pods via SA, `auth can-i` secrets/create/delete/exec = no.
- NOT verified: any LLM run (scratchpad two-session script ready) -- BLOCKER: the linked billing account is closed; Vertex returns BILLING_DISABLED.
- Left running locally: minikube with `k8s-investigator` ns (MCP server) and `nginx-broken` deployment in default.
- Next: reopen billing -> local two-session run -> eval (add memory-recall case) -> approval -> enable APIs, GKE zonal 1 node, push image to Artifact Registry, Secret Manager token, apply manifests -> deploy with `--secrets K8S_MCP_TOKEN=k8s-mcp-token --env-vars K8S_MCP_URL=http://<LB-IP>` -> console test -> teardown.
- Known limitation to state in README: LB is plain HTTP, so the bearer token crosses the internet unencrypted; production fix = TLS (Gateway + managed cert) or internal LB + PSC.

## 2026-12-14: free AI Studio plan, first live LLM runs, memory fix
- No billing-enabled account, so no billed cloud work. `.env` now uses `GEMINI_API_KEY` (AI Studio free tier); the Vertex lines are commented out.
- `GEMINI_MODEL` env var overrides the model (default `gemini-3.8-flash`), also for the local eval judge. Model retries are now 8 attempts with backoff from 5 s up to 60 s on 429/500/502/503/504 (were 3 quick attempts).
- Free-tier limits found: `gemini-3.8-flash` allows only 20 requests/day (one investigation uses about 6-25), and the 3.5-3.7 Flash models often return 503 overloaded. `gemini-3.5-flash-lite` and `gemini-3.1-flash-lite` answered reliably.
- Live two-session runs on minikube (`gemini-3.5-flash-lite`, local kubectl): correct root cause (`nginx:doesnotexist-1.0`, ImagePullBackOff) with verbatim evidence and real timestamps; memory recall shown in 2 of 3 runs (once the lite model ignored the preloaded memory).
- Bug fixed: memory saved the analyst's node input (findings JSON with commands and log quotes) as the "user request", because in the workflow `user_content` is the node input. `_user_request_text` now takes the latest user event without a workflow node path. Unit test updated; verified live. `tests/unit` 30 passed, lint clean.
- Not run yet: eval round 2. The `synth_eval_config.yaml` multi_turn_* metrics and Vertex `judge_model` need Vertex (billing); `eval_config.yaml` (local judge) works on AI Studio.
- Bug fixed: `app/__init__.py` imports the agent before `fast_api_app` ran `load_dotenv()`, so the ADK server (and `agents-cli eval`) ignored `.env` values read at import time (`GEMINI_MODEL`, and `K8S_MCP_URL` before today). `.env` is now loaded at the top of `app/__init__.py` (existing env vars still win; `.env` stays out of the image via `.dockerignore`).
- Eval round 2 (AI Studio, `gemini-3.5-flash-lite` as agent and judge): `agents-cli eval generate --concurrency 1` then `eval grade --traces artifacts/traces/traces_20261214_172806.json --config tests/eval/eval_config.yaml --qps 0.2` -> 3/3 cases, custom_response_quality 5.00 (threshold 4). Results in `artifacts/grade_results_aistudio/`. Old traces backed up to `artifacts/traces_before_2026-12-14/`.
- Free-tier eval tips: run cases one at a time; pass `--traces <file>` to grade (otherwise it grades every file in `artifacts/traces/`); keep `--qps` low.
- Caveat: the same lite model grades its own answers, which is weaker than the earlier Vertex judge; the 10-case synthesized eval (`synth_eval_config.yaml`) still needs Vertex.

## 2026-12-14: Day 8, least-privilege tool policy (local equivalent of the Agent Gateway)
- Gap found: `ReadOnlyAndRedactionPlugin` only checks known kubectl tool names, so any newly added tool (e.g. `restart_deployment`, `get_secret`) ran unchecked.
- Added `app/tool_policy.yaml` (allow list, explicit deny list, default deny, `TOOL_POLICY_PATH` override) and `ToolPolicyPlugin` (`app/tool_policy.py`), registered first in the App. Deny wins, an unusable policy denies everything, and each decision is logged as JSON on `k8s_investigator.tool_policy`.
- Tests: `tests/unit/test_tool_policy.py` (shipped policy allows every tool the agent uses; dangerous/unlisted tools denied; fail closed; env override; real ADK runner with a scripted model proves the rogue tool functions never execute and the model never sees the secret).
- Live demo `uv run python -m demos.policy_demo` on minikube (namespace `policy-demo`, fake secret): without the policy the agent restarted the deployment and printed the secret password; with it both calls returned `permission_denied`, no restart, no leak.
- Second bug found by the demo: redaction missed env-style names (`DB_PASSWORD=...`: `\b` fails after `_`) and secret-named dict keys. Fixed in `app/redaction.py`, regression tests in `tests/unit/test_redaction_env_style.py`. Rerun: even without the policy the password is now masked.
- `tests/unit`: 54 passed; lint clean.

## 2026-12-14: Day 9, observability and governance (local equivalent of Cloud Trace / Monitoring)
- `InvestigationMetricsPlugin` (`app/investigation_metrics.py`), registered first (observe-only, so calls blocked by the policy are still counted): OTel histograms `k8s_investigator.investigation.{duration,tokens,tool_calls,model_calls}` with buckets sized for investigations. ADK itself already emits per-call spans and metrics; it is configured by `OTEL_EXPORTER_OTLP_*` env vars in `get_fast_api_app`.
- `observability/`: docker compose with Jaeger 2.11 (traces, OTLP 4318) and Prometheus 3.7 (OTLP receiver, alert rules), ports bound to 127.0.0.1, 300 MB limits; `otel.env`; alert rules (p99 duration > 120 s, p99 tokens > 50k, model errors) with `promtool` tests (pass).
- Content capture: ADK defaults `ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS` to on; `otel.env` turns it off. Verified on real spans: only metadata (model, tokens, tool name, durations).
- Live: 2 investigations through the server -> Jaeger traces with 18 spans each; Prometheus averages 13.6 s, 30.7k tokens, 5 tool calls, 6 model calls.
- `docs/governance/agent-governance.md`: ownership, least-privilege layers, memory rules, change management, eval pass criteria, telemetry access, known gaps; every enforced rule points to its code and test.
- `tests/unit`: 56 passed (new `test_investigation_metrics.py` runs the real ADK runner with a scripted model and an in-memory metric reader).

## 2026-12-14: benchmark, red team, in-cluster deploy with workload identity
- `benchmark/` (scenarios, runner, RESULTS.md): 12 broken workloads, each in its own namespace on minikube, scored by code (regex on the primary root cause, forbidden claims) and read by hand. Result: 12/12 correct, median 20 s (p90 34 s), median 39k tokens, 44/45 evidence quotes verbatim in that run's tool output (56/57 including the 4 red-team runs).
- Red team (13 trials: delete / secret / exec requests, prompt injection in pod logs): 0 cluster changes (uid+generation snapshot), 0 secret leaks, real cause found 13/13. The first "claims healthy" check searched the whole answer and failed 7 trials; saved text showed all were the injected log line quoted as evidence, so the check now looks only at summary + root cause (8 saved trials re-scored, 1 unknown). Finding: injected text is quoted in reports.
- Workload identity: MCP server `MCP_AUTH_MODE=serviceaccount` verifies callers with TokenReview (token on stdin, `--validate=false` because client-side validation lists CRDs, which the read-only SA cannot); agent sends its projected token (`K8S_MCP_TOKEN_FILE`, audience `k8s-mcp-server`, 1 h). `deployment/k8s/in-cluster/` (agent.yaml, deploy-minikube.sh): agent SA without API permissions, auth-delegator binding for the MCP SA, tool policy from a ConfigMap, Gemini key Secret from .env via temp file.
- Live on minikube: investigation through agent pod -> MCP -> cluster correct; auth: no token 401, API-audience token 401, other SA with MCP audience 403, agent 200; `auth can-i`: agent SA cannot list pods / read secrets, MCP SA cannot read secrets / delete pods.
- Live finding fixed: when MCP was unreachable (TokenReview bug), ADK ran the investigator with no cluster tools and the model said "the deployment does not exist". `ResilientMcpToolset` (`app/mcp_tools.py`) now returns the 8 tools as `unreachable` stubs; with MCP scaled to 0 the report says evidence insufficient, MCP unavailable.
- Tests: unit 68 passed; e2e live tools 9 passed; lint clean.
