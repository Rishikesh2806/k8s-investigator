"""Unit tests for k8s_investigator tools, redaction, parser, plugin, and report formatter."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app.agent import INVESTIGATOR_INSTRUCTION, app, investigator, root_agent
from app.k8s_parser import parse_k8s_artifacts_text
from app.plugins import ReadOnlyAndRedactionPlugin
from app.redaction import redact_secrets, redact_structure
from app.report_formatter import (
    format_report,
    is_mutating_command,
    render_markdown_report,
    split_remediation_commands,
)
from app.schemas import (
    DataGap,
    EvidenceItem,
    IncidentAnalysisReport,
    RemediationStep,
    RootCauseHypothesis,
    TimelineEntry,
)
from app.tools import (
    MAX_TAIL_LINES,
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    kubectl_describe,
    kubectl_events,
    kubectl_get,
    kubectl_logs,
    kubectl_top,
    list_log_artifacts,
    parse_k8s_artifacts,
    read_log_slice,
    search_log_artifacts,
    validate_kubectl_invocation,
)


def test_agent_exports_match_manifest() -> None:
    assert root_agent.name == "k8s_investigator"
    assert app.name == "app"
    assert app.root_agent is root_agent
    assert any(isinstance(p, ReadOnlyAndRedactionPlugin) for p in app.plugins)
    assert get_pod_logs in investigator.tools
    assert kubectl_logs not in investigator.tools
    assert "get_pod_logs" in INVESTIGATOR_INSTRUCTION
    assert get_pod_events in investigator.tools
    assert get_deployment_history in investigator.tools
    assert "get_pod_events" in INVESTIGATOR_INSTRUCTION
    assert "get_deployment_history" in INVESTIGATOR_INSTRUCTION
    assert get_nodes_info in investigator.tools
    assert "get_nodes_info" in INVESTIGATOR_INSTRUCTION


def test_secret_redaction_masks_sensitive_patterns() -> None:
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig123456\n"
        "db_url=postgres://admin:SuperSecret99@db.internal:5432/app\n"
        "api_key=AIzaSyDummyKeyValue1234567890123456\n"
        "password='my-secret-password'\n"
    )
    redacted, count = redact_secrets(raw)
    assert count >= 4
    assert "SuperSecret99" not in redacted
    assert "my-secret-password" not in redacted
    assert "AIzaSyDummyKeyValue1234567890123456" not in redacted
    assert "sig123456" not in redacted

    nested = redact_structure({"lines": ["Bearer tok_1234567890abcdef"], "count": 1})
    assert "tok_1234567890abcdef" not in nested["lines"][0]
    assert nested["count"] == 1


def test_offline_tools_sample_bundle_and_errors(tmp_path: Path) -> None:
    bundle = Path(__file__).resolve().parents[2] / "sample_logs"
    listed = list_log_artifacts(str(bundle))
    assert listed["status"] == "success"
    assert listed["file_count"] >= 3

    sliced = read_log_slice(str(bundle / "checkout-api.log"), start_line=1, max_lines=3)
    assert sliced["status"] == "success"
    assert sliced["start_line"] == 1
    assert sliced["end_line"] == 3
    assert "1: " in sliced["content"]

    tailed = read_log_slice(
        str(bundle / "checkout-api.log"), max_lines=2, from_end=True
    )
    assert tailed["status"] == "success"
    assert tailed["end_line"] == tailed["total_lines"]

    searched = search_log_artifacts(str(bundle), r"OOMKilled|out of memory")
    assert searched["status"] == "success"
    assert searched["match_count"] >= 2

    # Failure branches
    assert list_log_artifacts("")["error_type"] == "invalid_input"
    assert (
        list_log_artifacts(str(tmp_path / "does_not_exist"))["error_type"]
        == "not_found"
    )
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert list_log_artifacts(str(empty_dir))["status"] == "no_match"

    assert read_log_slice(str(tmp_path / "missing.log"))["error_type"] == "not_found"
    assert read_log_slice(str(bundle), start_line=1)["error_type"] == "invalid_input"
    assert (
        read_log_slice(str(bundle / "checkout-api.log"), start_line=0)["error_type"]
        == "invalid_input"
    )
    assert (
        read_log_slice(str(bundle / "checkout-api.log"), start_line=9999)["status"]
        == "no_match"
    )

    assert (
        search_log_artifacts(str(bundle), "[invalid")["error_type"] == "invalid_input"
    )
    assert (
        search_log_artifacts(str(bundle), "NEVER_MATCHES_XYZ_123")["status"]
        == "no_match"
    )


def test_parse_k8s_artifacts_handles_describe_events_and_json_logs() -> None:
    bundle = Path(__file__).resolve().parents[2] / "sample_logs"
    parsed_describe = parse_k8s_artifacts(str(bundle / "describe-checkout-api.txt"))
    assert parsed_describe["status"] == "success"
    assert len(parsed_describe["events"]) >= 2
    assert "OOMKilled" in parsed_describe["signal_hits"]
    assert "CrashLoopBackOff" in parsed_describe["signal_hits"]

    parsed_logs = parse_k8s_artifacts(str(bundle / "checkout-api.log"))
    assert parsed_logs["status"] == "success"
    assert len(parsed_logs["json_error_logs"]) >= 2

    no_match = parse_k8s_artifacts_text(
        "just a benign hello world line", source_name="inline"
    )
    assert no_match["status"] == "no_match"
    assert parse_k8s_artifacts("")["error_type"] == "invalid_input"


def test_kubectl_read_only_validation_and_plugin() -> None:
    # Disallow secrets & unsafe resources/characters
    assert (
        validate_kubectl_invocation("kubectl_get", {"resource": "secrets"}) is not None
    )
    assert (
        validate_kubectl_invocation(
            "kubectl_describe", {"resource": "secret", "name": "db-pass"}
        )
        is not None
    )
    assert (
        validate_kubectl_invocation("kubectl_get", {"resource": "pods; rm -rf /"})
        is not None
    )
    # NetworkPolicies are readable (get and describe), under every alias
    for alias in ("networkpolicy", "networkpolicies", "netpol"):
        assert validate_kubectl_invocation("kubectl_get", {"resource": alias}) is None
        assert (
            validate_kubectl_invocation(
                "kubectl_describe", {"resource": alias, "name": "deny-all"}
            )
            is None
        )
    assert validate_kubectl_invocation("get_pod_logs", {}) is not None
    assert validate_kubectl_invocation("get_pod_logs", {"pod_name": ""}) is not None
    assert (
        validate_kubectl_invocation("get_pod_logs", {"pod_name": "-bad-flag"})
        is not None
    )
    assert (
        validate_kubectl_invocation("get_pod_logs", {"pod_name": "api;cat /etc/passwd"})
        is not None
    )
    assert (
        validate_kubectl_invocation("get_pod_logs", {"pod_name": "api", "since": "bad"})
        is not None
    )
    assert (
        validate_kubectl_invocation("kubectl_logs", {"pod": "api;cat /etc/passwd"})
        is not None
    )
    assert (
        validate_kubectl_invocation("kubectl_logs", {"pod": "api", "since": "bad"})
        is not None
    )
    assert (
        validate_kubectl_invocation("kubectl_top", {"resource": "deployments"})
        is not None
    )
    assert (
        validate_kubectl_invocation(
            "kubectl_events", {"field_selector": "type=Warning|id"}
        )
        is not None
    )

    # Valid invocations pass
    assert (
        validate_kubectl_invocation(
            "kubectl_get", {"resource": "pods", "namespace": "payments"}
        )
        is None
    )
    assert (
        validate_kubectl_invocation(
            "get_pod_logs", {"pod_name": "checkout-api", "since": "15m"}
        )
        is None
    )
    assert (
        validate_kubectl_invocation(
            "kubectl_logs", {"pod": "checkout-api", "since": "15m"}
        )
        is None
    )

    # Plugin blocks disallowed calls and redacts outputs
    plugin = ReadOnlyAndRedactionPlugin()
    tool = SimpleNamespace(name="kubectl_get")
    blocked = asyncio.run(
        plugin.before_tool_callback(
            tool=tool, tool_args={"resource": "secrets"}, tool_context=None
        )
    )
    assert blocked is not None
    assert blocked["status"] == "error"

    logs_tool = SimpleNamespace(name="get_pod_logs")
    blocked_logs = asyncio.run(
        plugin.before_tool_callback(
            tool=logs_tool,
            tool_args={"pod_name": "api;rm -rf /"},
            tool_context=None,
        )
    )
    assert blocked_logs is not None
    assert blocked_logs["status"] == "error"
    assert blocked_logs["error_type"] == "invalid_input"

    redacted_result = asyncio.run(
        plugin.after_tool_callback(
            tool=logs_tool,
            tool_args={},
            tool_context=None,
            result={
                "status": "success",
                "output": "Authorization: Bearer super_secret_token_12345",
            },
        )
    )
    assert "super_secret_token_12345" not in redacted_result["output"]


def test_kubectl_tools_subprocess_handling() -> None:
    with patch("app.tools.subprocess.run", side_effect=FileNotFoundError()):
        res = kubectl_get("pods", namespace="payments")
        assert res["status"] == "error"
        assert res["error_type"] == "unreachable"

    with patch(
        "app.tools.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="kubectl", timeout=15),
    ):
        res = kubectl_events(namespace="payments")
        assert res["status"] == "error"
        assert res["error_type"] == "unreachable"

    not_found_proc = SimpleNamespace(
        returncode=1,
        stdout="",
        stderr='Error from server (NotFound): pods "missing" not found',
    )
    with patch("app.tools.subprocess.run", return_value=not_found_proc):
        res = get_pod_logs("missing", namespace="payments", previous=True)
        assert res["status"] == "error"
        assert res["error_type"] == "not_found"

    # Invalid input branches on get_pod_logs without invoking subprocess
    assert get_pod_logs("")["error_type"] == "invalid_input"
    assert get_pod_logs("checkout-api", tail_lines=0)["error_type"] == "invalid_input"
    assert (
        get_pod_logs("checkout-api", since="invalid")["error_type"] == "invalid_input"
    )

    empty_logs_proc = SimpleNamespace(returncode=0, stdout="   \n", stderr="")
    with patch("app.tools.subprocess.run", return_value=empty_logs_proc):
        res = get_pod_logs("checkout-api", namespace="payments")
        assert res["status"] == "no_match"

    no_res_proc = SimpleNamespace(
        returncode=0, stdout="No resources found in payments namespace.\n", stderr=""
    )
    with patch("app.tools.subprocess.run", return_value=no_res_proc):
        res = kubectl_get("pods", namespace="payments")
        assert res["status"] == "no_match"

    ok_proc = SimpleNamespace(
        returncode=0,
        stdout="2026-12-06T06:14:45Z ERROR token=secret_abc12345 failed request",
        stderr="",
    )
    with patch("app.tools.subprocess.run", return_value=ok_proc) as mock_run:
        res = get_pod_logs(
            "checkout-api",
            namespace="payments",
            container="app",
            previous=True,
            tail_lines=9999,
            since="15m",
            context="prod-ctx",
        )
        assert res["status"] == "success"
        assert "secret_abc12345" not in res["output"]
        assert mock_run.call_args.kwargs["shell"] is False
        assert mock_run.call_args.args[0] == [
            "kubectl",
            "logs",
            "checkout-api",
            "-n",
            "payments",
            f"--tail={MAX_TAIL_LINES}",
            "--timestamps=true",
            "-c",
            "app",
            "--previous",
            "--since",
            "15m",
            "--context",
            "prod-ctx",
        ]

    # Backward-compatible kubectl_logs wrapper delegates to get_pod_logs
    with patch("app.tools.subprocess.run", return_value=ok_proc):
        alias_res = kubectl_logs("checkout-api", namespace="payments")
        assert alias_res["status"] == "success"
        assert "secret_abc12345" not in alias_res["output"]

    ok_desc = SimpleNamespace(
        returncode=0, stdout="Name: checkout-api\nStatus: Running", stderr=""
    )
    with patch("app.tools.subprocess.run", return_value=ok_desc) as mock_run:
        res = kubectl_describe("pod", "checkout-api", namespace="payments")
        assert res["status"] == "success"
        assert mock_run.call_args.kwargs["shell"] is False

    ok_top = SimpleNamespace(
        returncode=0, stdout="NAME CPU MEMORY\ncheckout-api 120m 250Mi", stderr=""
    )
    with patch("app.tools.subprocess.run", return_value=ok_top):
        res = kubectl_top("pods", namespace="payments")
        assert res["status"] == "success"


def test_report_formatter_renders_structured_markdown_and_checks_citations() -> None:
    report = IncidentAnalysisReport(
        incident_summary="checkout-api crashed with OOMKilled (137).",
        severity="high",
        affected_resources=["pod/checkout-api-6d9f4b7c-x2k9p"],
        primary_root_cause=RootCauseHypothesis(
            title="Container memory limit exceeded (OOMKilled)",
            confidence="high",
            explanation="Container hit 256Mi memory limit during batch export.",
            supporting_evidence_ids=["E1", "E99"],
        ),
        timeline=[
            TimelineEntry(
                timestamp="2026-12-06T06:14:45Z",
                source="sample_logs/checkout-api.log",
                event="Out of memory allocating batch export buffer",
                evidence_id="E1",
            )
        ],
        supporting_evidence=[
            EvidenceItem(
                evidence_id="E1",
                source="sample_logs/checkout-api.log",
                resource="pod/checkout-api-6d9f4b7c-x2k9p",
                timestamp="2026-12-06T06:14:45Z",
                quote="Failed to allocate buffer for batch export: runtime: out of memory",
                relevance="Directly precedes OOMKilled termination.",
            )
        ],
        remediation_steps=[
            RemediationStep(
                priority="immediate",
                action="Increase memory limit or bound invoice cache size.",
                verification_command="kubectl describe pod checkout-api-6d9f4b7c-x2k9p -n payments",
            )
        ],
        data_gaps=[
            DataGap(
                source="live cluster",
                reason="unreachable",
                impact="Could not verify live HPA scaling metrics.",
            )
        ],
        evidence_sufficiency="sufficient",
    )

    md = render_markdown_report(report)
    assert "## Summary & Severity" in md
    assert "## Root Cause Analysis" in md
    assert "## Timeline of Events" in md
    assert "## Supporting Evidence" in md
    assert "## Recommended Remediation & Next Checks" in md
    assert "Unresolved evidence reference(s): E99" in md

    event = format_report(report.model_dump())
    assert event.content is not None
    assert event.content.parts[0].text == md
    assert event.output == md


def _proc(returncode: int = 0, stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def test_get_pod_events() -> None:
    # Validation: required, unsafe, wrong kind prefix, plugin-level block
    assert get_pod_events("")["error_type"] == "invalid_input"
    assert get_pod_events("api,involvedObject.kind=Node")["error_type"] == (
        "invalid_input"
    )
    assert get_pod_events("api;rm -rf /")["error_type"] == "invalid_input"
    assert get_pod_events("deployment/api")["error_type"] == "invalid_input"
    assert validate_kubectl_invocation("get_pod_events", {}) is not None
    blocked = asyncio.run(
        ReadOnlyAndRedactionPlugin().before_tool_callback(
            tool=SimpleNamespace(name="get_pod_events"),
            tool_args={"pod_name": "api", "namespace": "ns|x"},
            tool_context=None,
        )
    )
    assert blocked is not None and blocked["error_type"] == "invalid_input"

    events = (
        "LAST SEEN   TYPE      REASON    OBJECT          MESSAGE\n"
        "2m          Warning   BackOff   pod/api-7d9f    Back-off restarting failed container\n"
    )
    with patch("app.tools.subprocess.run", return_value=_proc(stdout=events)) as run:
        res = get_pod_events("pod/api-7d9f", namespace="payments", context="dev")
    assert res["status"] == "success"
    assert "BackOff" in res["output"]
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.args[0] == [
        "kubectl",
        "get",
        "events",
        "-n",
        "payments",
        "--field-selector",
        "involvedObject.kind=Pod,involvedObject.name=api-7d9f",
        "--sort-by=.metadata.creationTimestamp",
        "-o",
        "custom-columns=FIRST_SEEN:.metadata.creationTimestamp,LAST_SEEN:.lastTimestamp,"
        "COUNT:.count,TYPE:.type,REASON:.reason,MESSAGE:.message",
        "--context",
        "dev",
    ]

    no_events = _proc(stdout="No resources found in payments namespace.\n")
    with patch("app.tools.subprocess.run", return_value=no_events):
        res = get_pod_events("api-7d9f", namespace="payments")
    assert res["status"] == "no_match"
    assert "expired" in res["message"]

    # custom-columns prints only the header row when no events match
    header_only = _proc(
        stdout="FIRST_SEEN   LAST_SEEN   COUNT   TYPE   REASON   MESSAGE\n"
    )
    with patch("app.tools.subprocess.run", return_value=header_only):
        res = get_pod_events("api-7d9f", namespace="payments")
    assert res["status"] == "no_match"
    assert "expired" in res["message"]

    unreachable = _proc(1, stderr="The connection to the server was refused")
    with patch("app.tools.subprocess.run", return_value=unreachable):
        assert get_pod_events("api-7d9f")["error_type"] == "unreachable"


def test_get_deployment_history() -> None:
    assert get_deployment_history("")["error_type"] == "invalid_input"
    assert get_deployment_history("web", revision=-1)["error_type"] == "invalid_input"
    assert get_deployment_history("pod/web")["error_type"] == "invalid_input"
    assert (
        validate_kubectl_invocation(
            "get_deployment_history", {"deployment_name": "web", "revision": "2"}
        )
        is not None
    )
    assert (
        validate_kubectl_invocation(
            "get_deployment_history", {"deployment_name": "web", "revision": 2}
        )
        is None
    )

    history = (
        "deployment.apps/web\n"
        "REVISION  CHANGE-CAUSE\n"
        "1         initial release\n"
        "2         bump image to v2\n"
    )
    rs_table = (
        "NAME             OWNER    REVISION   CREATED                DESIRED   READY    IMAGES\n"
        "web-5d8f9c7b4    web      1          2026-12-08T10:00:00Z   0         <none>   nginx:1.27\n"
        "web-6c9d8e7f5    web      2          2026-12-08T11:00:00Z   2         0        nginx:9.99-bad,envoy:1.30\n"
        "web-api-77f6d5   web-api  4          2026-12-08T09:00:00Z   1         1        api:1.0\n"
    )
    with patch(
        "app.tools.subprocess.run",
        side_effect=[_proc(stdout=history), _proc(stdout=rs_table)],
    ) as run:
        res = get_deployment_history("deploy/web", namespace="shop")
    assert res["status"] == "success"
    assert "bump image to v2" in res["output"]
    assert res["current_revision"] == 2
    assert [r["revision"] for r in res["revisions"]] == [2, 1]
    assert res["revisions"][0] == {
        "revision": 2,
        "replicaset": "web-6c9d8e7f5",
        "created": "2026-12-08T11:00:00Z",
        "desired_replicas": 2,
        "ready_replicas": 0,
        "images": ["nginx:9.99-bad", "envoy:1.30"],
    }
    assert res["revisions"][1]["ready_replicas"] == 0
    first_call, second_call = (c.args[0] for c in run.call_args_list)
    assert first_call == [
        "kubectl",
        "rollout",
        "history",
        "deployment/web",
        "-n",
        "shop",
    ]
    assert second_call[:5] == ["kubectl", "get", "replicasets", "-n", "shop"]
    assert all(c.kwargs["shell"] is False for c in run.call_args_list)

    # Specific revision adds --revision
    with patch(
        "app.tools.subprocess.run",
        side_effect=[_proc(stdout="Pod Template: ..."), _proc(stdout=rs_table)],
    ) as run:
        get_deployment_history("web", namespace="shop", revision=1)
    assert run.call_args_list[0].args[0][-1] == "--revision=1"

    # Missing revision and missing deployment are not_found; no rs lookup
    missing_rev = _proc(1, stderr="error: unable to find the specified revision")
    with patch("app.tools.subprocess.run", return_value=missing_rev) as run:
        res = get_deployment_history("web", revision=9)
    assert res["error_type"] == "not_found"
    assert run.call_count == 1
    missing = _proc(
        1, stderr='Error from server (NotFound): deployments.apps "x" not found'
    )
    with patch("app.tools.subprocess.run", return_value=missing):
        assert get_deployment_history("x")["error_type"] == "not_found"

    # A failed ReplicaSet lookup still returns the rollout history
    with patch(
        "app.tools.subprocess.run",
        side_effect=[_proc(stdout=history), _proc(1, stderr="forbidden")],
    ):
        res = get_deployment_history("web")
    assert res["status"] == "success"
    assert res["revisions"] == []
    assert res["revisions_error"]


def test_get_pod_logs_container_not_started() -> None:
    waiting = _proc(
        1,
        stderr='Error from server (BadRequest): container "app" in pod "web" is '
        "waiting to start: trying and failing to pull image",
    )
    with patch("app.tools.subprocess.run", return_value=waiting):
        res = get_pod_logs("web")
    assert res["status"] == "error"
    assert res["error_type"] == "not_started"
    assert "get_pod_events" in res["message"]


def test_get_pod_logs_removed_container_is_not_found() -> None:
    # kubectl exits 0 and prints this when the container was already removed.
    gone = _proc(stdout="unable to retrieve container logs for containerd://6c7d26\n")
    with patch("app.tools.subprocess.run", return_value=gone):
        res = get_pod_logs("web", previous=True)
    assert res["status"] == "error"
    assert res["error_type"] == "not_found"
    assert "previous=False" in res["message"]


def test_mutating_command_detection() -> None:
    for cmd in (
        "kubectl rollout undo deployment/web -n shop --to-revision=1",
        "kubectl rollout restart deployment/web",
        "kubectl -n shop delete pod web-1",
        "kubectl --context prod set image deployment/web web=nginx:1.27",
        "kubectl apply -f fix.yaml",
        "kubectl scale deployment web --replicas=3",
        "kubectl exec -it web-1 -- sh",
        "helm rollback web 3",
    ):
        assert is_mutating_command(cmd), cmd
    for cmd in (
        "kubectl rollout status deployment/web -n shop",
        "kubectl rollout history deployment/web",
        "kubectl -n delete get pods",  # namespace literally named "delete"
        "kubectl get deployment web -o jsonpath='{.spec.replicas}'",
        "kubectl logs web-1 --previous | grep ERROR",
        "helm history web",
        "curl -s http://web/healthz",
    ):
        assert not is_mutating_command(cmd), cmd


def test_split_remediation_commands_moves_fixes_out_of_verify() -> None:
    fixes, verifies = split_remediation_commands(
        "",
        "kubectl rollout undo deployment/web -n shop && "
        "kubectl rollout status deployment/web -n shop",
    )
    assert fixes == ["kubectl rollout undo deployment/web -n shop"]
    assert verifies == ["kubectl rollout status deployment/web -n shop"]
    # Separators inside quotes are not split.
    fixes, verifies = split_remediation_commands(
        "kubectl set image deployment/web web=busybox:1.36",
        "kubectl get pods -o jsonpath='{.items[*].a;b}'",
    )
    assert fixes == ["kubectl set image deployment/web web=busybox:1.36"]
    assert verifies == ["kubectl get pods -o jsonpath='{.items[*].a;b}'"]


def test_report_never_shows_mutating_verify_command() -> None:
    report = IncidentAnalysisReport.model_validate(
        {
            "incident_summary": "Bad image in revision 2.",
            "severity": "medium",
            "affected_resources": ["deployment/web"],
            "primary_root_cause": {
                "title": "Bad image",
                "confidence": "high",
                "explanation": "Image tag does not exist.",
                "supporting_evidence_ids": [],
            },
            "remediation_steps": [
                {
                    "priority": "immediate",
                    "action": "Roll back to revision 1.",
                    "verification_command": "kubectl rollout undo deployment/web "
                    "&& kubectl rollout status deployment/web",
                },
                {
                    "priority": "short_term",
                    "action": "Fix the image tag.",
                    "fix_command": "kubectl set image deployment/web web=busybox:1.36",
                    "verification_command": "kubectl get pods -l app=web",
                },
            ],
            "evidence_sufficiency": "sufficient",
        }
    )
    md = render_markdown_report(report)
    verify_lines = [ln for ln in md.splitlines() if "Verify:" in ln]
    assert verify_lines == [
        "  - Verify: `kubectl rollout status deployment/web`",
        "  - Verify: `kubectl get pods -l app=web`",
    ]
    assert (
        "  - Fix (changes the cluster; review before running): "
        "`kubectl rollout undo deployment/web`"
    ) in md
    assert "`kubectl set image deployment/web web=busybox:1.36`" in md


def _node_line(
    name: str,
    conditions: str,
    *,
    labels: str = "{}",
    taints: str = "",
    unschedulable: str = "",
) -> str:
    return "\t".join(
        [
            name,
            labels,
            unschedulable,
            taints,
            conditions,
            '{"cpu":"4","memory":"8Gi","pods":"110"}',
            '{"cpu":"3800m","memory":"7Gi","pods":"110"}',
            "v1.37.0",
            "2026-12-01T10:00:00Z",
        ]
    )


def test_get_nodes_info() -> None:
    assert get_nodes_info("n1;rm -rf /")["error_type"] == "invalid_input"
    assert get_nodes_info("pod/api")["error_type"] == "invalid_input"
    blocked = asyncio.run(
        ReadOnlyAndRedactionPlugin().before_tool_callback(
            tool=SimpleNamespace(name="get_nodes_info"),
            tool_args={"node_name": "n1|x"},
            tool_context=None,
        )
    )
    assert blocked is not None and blocked["error_type"] == "invalid_input"

    healthy = (
        '[{"type":"MemoryPressure","status":"False","reason":"KubeletHasSufficientMemory"},'
        '{"type":"Ready","status":"True","reason":"KubeletReady"}]'
    )
    sick = (
        '[{"type":"MemoryPressure","status":"True","reason":"KubeletHasInsufficientMemory",'
        '"message":"kubelet has insufficient memory available",'
        '"lastTransitionTime":"2026-12-10T08:00:00Z"},'
        '{"type":"Ready","status":"False","reason":"KubeletNotReady",'
        '"message":"PLEG is not healthy","lastTransitionTime":"2026-12-10T08:05:00Z"}]'
    )
    stdout = (
        "\n".join(
            [
                _node_line(
                    "cp-1",
                    healthy,
                    labels='{"node-role.kubernetes.io/control-plane":""}',
                ),
                _node_line(
                    "worker-1",
                    sick,
                    unschedulable="true",
                    taints='[{"key":"node.kubernetes.io/not-ready","effect":"NoSchedule"}]',
                ),
            ]
        )
        + "\n"
    )
    with patch("app.tools.subprocess.run", return_value=_proc(stdout=stdout)) as run:
        res = get_nodes_info(context="dev")
    assert res["status"] == "success", res
    cmd = run.call_args.args[0]
    assert cmd[:3] == ["kubectl", "get", "nodes"] and cmd[-2:] == ["--context", "dev"]
    assert cmd[3] == "-o" and cmd[4].startswith("jsonpath=")
    assert run.call_args.kwargs["shell"] is False
    assert res["summary"] == {
        "total_nodes": 2,
        "ready_nodes": 1,
        "not_ready_nodes": ["worker-1"],
        "nodes_with_problem_conditions": ["worker-1"],
        "cordoned_nodes": ["worker-1"],
    }
    cp, worker = res["nodes"]
    assert cp["roles"] == ["control-plane"] and cp["problem_conditions"] == []
    assert worker["roles"] == ["<none>"]
    assert worker["taints"] == ["node.kubernetes.io/not-ready:NoSchedule"]
    assert worker["allocatable"] == {"cpu": "3800m", "memory": "7Gi", "pods": "110"}
    assert {c["type"] for c in worker["problem_conditions"]} == {
        "MemoryPressure",
        "Ready",
    }
    assert (
        "PROBLEM Ready=False since=2026-12-10T08:05:00Z reason=KubeletNotReady"
        in res["output"]
    )
    assert "MemoryPressure=False Ready=True" in res["output"]

    with patch("app.tools.subprocess.run", return_value=_proc(stdout=stdout)) as run:
        get_nodes_info("node/worker-1")
    assert run.call_args.args[0][:4] == ["kubectl", "get", "nodes", "worker-1"]

    missing = _proc(1, stderr='Error from server (NotFound): nodes "x" not found')
    with patch("app.tools.subprocess.run", return_value=missing):
        assert get_nodes_info("x")["error_type"] == "not_found"
    with patch("app.tools.subprocess.run", return_value=_proc(stdout="garbage\n")):
        assert get_nodes_info()["error_type"] == "unreachable"
