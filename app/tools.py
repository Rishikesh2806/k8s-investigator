"""Offline log/artifact tools and strictly read-only live kubectl tools."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from app.k8s_parser import parse_k8s_artifacts_text
from app.redaction import redact_secrets

ALLOWED_ARTIFACT_EXTENSIONS = {".log", ".txt", ".json", ".yaml", ".yml", ".out", ".err"}
MAX_SLICE_LINES = 400
MAX_SLICE_BYTES = 32_768
MAX_SEARCH_MATCHES = 100
MAX_FILES_LISTED = 200
MAX_TAIL_LINES = 500
MAX_KUBECTL_OUTPUT_BYTES = 40_000
KUBECTL_TIMEOUT_SECONDS = 15

ALLOWED_GET_DESCRIBE_RESOURCES = frozenset(
    {
        "pod",
        "pods",
        "po",
        "deployment",
        "deployments",
        "deploy",
        "replicaset",
        "replicasets",
        "rs",
        "statefulset",
        "statefulsets",
        "sts",
        "daemonset",
        "daemonsets",
        "ds",
        "job",
        "jobs",
        "cronjob",
        "cronjobs",
        "cj",
        "service",
        "services",
        "svc",
        "endpoints",
        "ep",
        "ingress",
        "ingresses",
        "ing",
        "node",
        "nodes",
        "no",
        "event",
        "events",
        "ev",
        "persistentvolumeclaim",
        "persistentvolumeclaims",
        "pvc",
        "persistentvolume",
        "persistentvolumes",
        "pv",
        "configmap",
        "configmaps",
        "cm",
        "horizontalpodautoscaler",
        "horizontalpodautoscalers",
        "hpa",
        "namespace",
        "namespaces",
        "ns",
        "networkpolicy",
        "networkpolicies",
        "netpol",
    }
)
ALLOWED_TOP_RESOURCES = frozenset({"pod", "pods", "po", "node", "nodes", "no"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_SAFE_SELECTOR_RE = re.compile(r"^[A-Za-z0-9._:/=,!()\[\]\s-]+$")
_SAFE_SINCE_RE = re.compile(r"^\d+[smhd]$")
_FORBIDDEN_TOKENS = (";", "|", "&", "`", "$", ">", "<", "\n", "\r")


def _err(error_type: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"status": "error", "error_type": error_type, "message": message, **extra}


def _truncate_text(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated + "\n... [TRUNCATED]", True


def _validate_identifier(
    value: str, field_name: str, required: bool = False
) -> str | None:
    stripped = value.strip()
    if not stripped:
        if required:
            return f"'{field_name}' must be a non-empty string."
        return None
    if stripped.startswith("-") or not _SAFE_IDENT_RE.match(stripped):
        return f"'{field_name}' contains unsafe or disallowed characters: {value!r}."
    return None


def _validate_selector(value: str, field_name: str) -> str | None:
    stripped = value.strip()
    if not stripped:
        return None
    if stripped.startswith("-") or any(tok in stripped for tok in _FORBIDDEN_TOKENS):
        return f"'{field_name}' contains disallowed characters."
    if not _SAFE_SELECTOR_RE.match(stripped):
        return f"'{field_name}' has invalid selector syntax."
    return None


def validate_kubectl_invocation(
    tool_name: str, tool_args: dict[str, Any]
) -> str | None:
    """Validates that a kubectl tool invocation is strictly read-only and safe.

    Returns an error message string if invalid, or None if safe.
    """
    if tool_name not in {
        "kubectl_get",
        "get_pod_logs",
        "kubectl_logs",
        "kubectl_describe",
        "kubectl_events",
        "kubectl_top",
        "get_pod_events",
        "get_deployment_history",
        "get_nodes_info",
    }:
        return None

    required_keys: dict[str, tuple[str, ...]] = {
        "get_pod_logs": ("pod_name",),
        "kubectl_logs": ("pod",),
        "kubectl_describe": ("name",),
        "get_pod_events": ("pod_name",),
        "get_deployment_history": ("deployment_name",),
    }
    for req_key in required_keys.get(tool_name, ()):
        raw_req = tool_args.get(req_key)
        if raw_req is None:
            return f"'{req_key}' must be a non-empty string."
        if not isinstance(raw_req, str):
            return f"'{req_key}' must be a string."

    for key in (
        "namespace",
        "context",
        "container",
        "pod",
        "pod_name",
        "name",
        "deployment_name",
        "node_name",
    ):
        val = tool_args.get(key)
        if val is not None and isinstance(val, str):
            required = key in required_keys.get(tool_name, ())
            if err := _validate_identifier(val, key, required=required):
                return err

    for sel_key in ("label_selector", "field_selector"):
        val = tool_args.get(sel_key)
        if val is not None and isinstance(val, str):
            if err := _validate_selector(val, sel_key):
                return err

    if tool_name in {"kubectl_get", "kubectl_describe"}:
        resource = str(tool_args.get("resource", "")).strip().lower()
        if not resource:
            return "'resource' must be provided."
        if resource in {"secret", "secrets"}:
            return "Reading Kubernetes Secrets is disallowed for security."
        if resource not in ALLOWED_GET_DESCRIBE_RESOURCES:
            return (
                f"Resource {resource!r} is not in the read-only allowlist. "
                f"Allowed resources include pods, deployments, events, nodes, services, endpoints, "
                f"networkpolicies, pvc, configmaps."
            )

    if tool_name == "kubectl_top":
        resource = str(tool_args.get("resource", "pods")).strip().lower()
        if resource not in ALLOWED_TOP_RESOURCES:
            return f"kubectl_top only supports 'pods' or 'nodes', got {resource!r}."

    if tool_name in {"get_pod_logs", "kubectl_logs"}:
        since = str(tool_args.get("since", "")).strip()
        if since and not _SAFE_SINCE_RE.match(since):
            return "'since' must be a duration like '15m', '2h', or '1d'."

    if tool_name == "get_deployment_history":
        revision = tool_args.get("revision", 0)
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            return "'revision' must be a non-negative integer (0 = all revisions)."

    return None


def _strip_kind_prefix(value: str, prefixes: tuple[str, ...]) -> str | None:
    """Strips an optional `kind/` prefix (e.g. `pod/api` -> `api`).

    Returns None when a different kind prefix remains, so callers can reject it.
    """
    stripped = value.strip()
    lowered = stripped.lower()
    for prefix in prefixes:
        if lowered.startswith(prefix + "/"):
            stripped = stripped[len(prefix) + 1 :]
            break
    if "/" in stripped:
        return None
    return stripped


def _run_kubectl(cmd_args: list[str], context: str = "") -> dict[str, Any]:
    """Executes an allowlisted, read-only kubectl command with shell=False."""
    full_cmd = ["kubectl", *cmd_args]
    if context.strip():
        full_cmd.extend(["--context", context.strip()])

    try:
        proc = subprocess.run(
            full_cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=KUBECTL_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        return _err(
            "unreachable",
            "The 'kubectl' binary was not found on PATH. Use offline log/artifact tools or install kubectl.",
            command=" ".join(full_cmd),
        )
    except subprocess.TimeoutExpired:
        return _err(
            "unreachable",
            f"kubectl timed out after {KUBECTL_TIMEOUT_SECONDS}s.",
            command=" ".join(full_cmd),
        )
    except OSError as exc:
        return _err(
            "unreachable",
            f"Failed to execute kubectl: {exc}",
            command=" ".join(full_cmd),
        )

    stdout, _ = redact_secrets(proc.stdout or "")
    stderr, _ = redact_secrets(proc.stderr or "")
    combined_err = stderr.strip()

    if proc.returncode != 0:
        lower_err = combined_err.lower()
        if "not found" in lower_err or "notfound" in lower_err:
            return _err(
                "not_found",
                combined_err or "Requested Kubernetes resource was not found.",
                command=" ".join(full_cmd),
            )
        if any(
            marker in lower_err
            for marker in (
                "unable to connect",
                "connection refused",
                "no such host",
                "i/o timeout",
                "context",
                "unauthorized",
                "forbidden",
                "certificate",
                "kubeconfig",
                "the connection to the server",
            )
        ):
            return _err(
                "unreachable",
                combined_err or "Cluster is unreachable or unauthorized.",
                command=" ".join(full_cmd),
            )
        return _err(
            "unreachable",
            combined_err or f"kubectl exited with status {proc.returncode}.",
            command=" ".join(full_cmd),
        )

    cleaned = stdout.strip()
    if not cleaned or cleaned.lower().startswith("no resources found"):
        return {
            "status": "no_match",
            "command": " ".join(full_cmd),
            "output": "",
            "message": cleaned or "Command succeeded with empty output.",
        }

    bounded, truncated = _truncate_text(stdout, MAX_KUBECTL_OUTPUT_BYTES)
    return {
        "status": "success",
        "command": " ".join(full_cmd),
        "truncated": truncated,
        "output": bounded,
    }


def list_log_artifacts(path: str) -> dict[str, Any]:
    """Lists readable Kubernetes log, event, or describe artifact files at a path."""
    if not path or not path.strip():
        return _err("invalid_input", "Path cannot be empty.")

    target = Path(path.strip()).expanduser()
    if not target.exists():
        return _err("not_found", f"Path does not exist: {target}")

    files: list[dict[str, Any]] = []
    try:
        candidates = (
            [target]
            if target.is_file()
            else sorted(p for p in target.rglob("*") if p.is_file())
        )
    except OSError as exc:
        return _err("unreadable", f"Failed to scan path {target}: {exc}")

    for file_path in candidates:
        if (
            file_path.suffix.lower() not in ALLOWED_ARTIFACT_EXTENSIONS
            and target.is_dir()
        ):
            continue
        try:
            size_bytes = file_path.stat().st_size
            with file_path.open("r", encoding="utf-8", errors="replace") as handle:
                line_count = sum(1 for _ in handle)
            files.append(
                {
                    "path": str(file_path),
                    "name": file_path.name,
                    "size_bytes": size_bytes,
                    "line_count": line_count,
                }
            )
        except OSError:
            continue
        if len(files) >= MAX_FILES_LISTED:
            break

    if not files:
        return {
            "status": "no_match",
            "path": str(target),
            "files": [],
            "message": "No readable log/artifact files found at the specified path.",
        }

    return {
        "status": "success",
        "path": str(target),
        "file_count": len(files),
        "files": files,
    }


def read_log_slice(
    file_path: str,
    start_line: int = 1,
    max_lines: int = 200,
    from_end: bool = False,
) -> dict[str, Any]:
    """Reads a bounded, line-numbered, secret-redacted slice of a local log or artifact file."""
    if not file_path or not file_path.strip():
        return _err("invalid_input", "file_path cannot be empty.")
    if start_line < 1 or max_lines < 1:
        return _err("invalid_input", "start_line and max_lines must be >= 1.")

    target = Path(file_path.strip()).expanduser()
    if not target.exists():
        return _err("not_found", f"File does not exist: {target}")
    if not target.is_file():
        return _err("invalid_input", f"Path is not a regular file: {target}")

    capped_lines = min(max_lines, MAX_SLICE_LINES)
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            all_lines = handle.read().splitlines()
    except OSError as exc:
        return _err("unreadable", f"Could not read file {target}: {exc}")

    total_lines = len(all_lines)
    if total_lines == 0:
        return {
            "status": "no_match",
            "file_path": str(target),
            "total_lines": 0,
            "content": "",
            "message": "File is empty.",
        }

    if from_end:
        start_idx = max(0, total_lines - capped_lines)
        end_idx = total_lines
    else:
        if start_line > total_lines:
            return {
                "status": "no_match",
                "file_path": str(target),
                "total_lines": total_lines,
                "content": "",
                "message": f"start_line {start_line} exceeds total_lines ({total_lines}).",
            }
        start_idx = start_line - 1
        end_idx = min(total_lines, start_idx + capped_lines)

    numbered_lines = [
        f"{idx}: {all_lines[idx - 1]}" for idx in range(start_idx + 1, end_idx + 1)
    ]
    raw_slice = "\n".join(numbered_lines)
    redacted, redaction_count = redact_secrets(raw_slice)
    bounded, truncated = _truncate_text(redacted, MAX_SLICE_BYTES)

    return {
        "status": "success",
        "file_path": str(target),
        "total_lines": total_lines,
        "start_line": start_idx + 1,
        "end_line": end_idx,
        "truncated": truncated,
        "redactions_applied": redaction_count,
        "content": bounded,
    }


def search_log_artifacts(
    path: str,
    pattern: str,
    max_matches: int = 50,
    context_lines: int = 2,
    case_sensitive: bool = False,
) -> dict[str, Any]:
    """Searches a log file or directory for a regex pattern and returns redacted matches with context."""
    if not path or not path.strip():
        return _err("invalid_input", "path cannot be empty.")
    if not pattern or not pattern.strip():
        return _err("invalid_input", "pattern cannot be empty.")

    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        return _err("invalid_input", f"Invalid regex pattern: {exc}")

    target = Path(path.strip()).expanduser()
    if not target.exists():
        return _err("not_found", f"Path does not exist: {target}")

    capped_matches = max(1, min(max_matches, MAX_SEARCH_MATCHES))
    ctx = max(0, min(context_lines, 5))

    candidates = (
        [target]
        if target.is_file()
        else sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in ALLOWED_ARTIFACT_EXTENSIONS
        )
    )

    matches: list[dict[str, Any]] = []
    for file_path in candidates:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for idx, line in enumerate(lines):
            if compiled.search(line):
                lo = max(0, idx - ctx)
                hi = min(len(lines), idx + ctx + 1)
                snippet = "\n".join(f"{n + 1}: {lines[n]}" for n in range(lo, hi))
                redacted_snippet, _ = redact_secrets(snippet)
                matches.append(
                    {
                        "file": str(file_path),
                        "line": idx + 1,
                        "snippet": redacted_snippet,
                    }
                )
                if len(matches) >= capped_matches:
                    break
        if len(matches) >= capped_matches:
            break

    if not matches:
        return {
            "status": "no_match",
            "path": str(target),
            "pattern": pattern,
            "matches": [],
            "message": f"No lines matched pattern {pattern!r}.",
        }

    return {
        "status": "success",
        "path": str(target),
        "pattern": pattern,
        "match_count": len(matches),
        "matches": matches,
    }


def parse_k8s_artifacts(path_or_text: str) -> dict[str, Any]:
    """Parses Kubernetes events, describe outputs, or JSON logs from a file path or raw text."""
    if not path_or_text or not path_or_text.strip():
        return _err("invalid_input", "path_or_text cannot be empty.")

    stripped = path_or_text.strip()
    looks_like_path = (
        "\n" not in stripped
        and len(stripped) < 260
        and (
            "/" in stripped
            or "\\" in stripped
            or stripped.endswith(tuple(ALLOWED_ARTIFACT_EXTENSIONS))
        )
    )
    if looks_like_path:
        target = Path(stripped).expanduser()
        if not target.exists():
            return _err("not_found", f"File does not exist: {target}")
        if not target.is_file():
            return _err("invalid_input", f"Path is a directory, not a file: {target}")
        try:
            content = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return _err("unreadable", f"Failed to read {target}: {exc}")
        return parse_k8s_artifacts_text(content, source_name=str(target))

    return parse_k8s_artifacts_text(stripped, source_name="inline_text")


def kubectl_get(
    resource: str,
    namespace: str = "default",
    name: str = "",
    label_selector: str = "",
    all_namespaces: bool = False,
    context: str = "",
) -> dict[str, Any]:
    """Runs read-only `kubectl get` to inspect pods, deployments, nodes, services, endpoints, NetworkPolicies, PVCs, or namespaces."""
    args_dict = {
        "resource": resource,
        "namespace": namespace,
        "name": name,
        "label_selector": label_selector,
        "context": context,
    }
    if err := validate_kubectl_invocation("kubectl_get", args_dict):
        return _err("invalid_input", err)

    cmd = ["get", resource.strip().lower()]
    if name.strip():
        cmd.append(name.strip())
    if all_namespaces:
        cmd.append("-A")
    elif namespace.strip():
        cmd.extend(["-n", namespace.strip()])
    if label_selector.strip():
        cmd.extend(["-l", label_selector.strip()])
    cmd.extend(["-o", "wide"])
    return _run_kubectl(cmd, context=context)


def get_pod_logs(
    pod_name: str,
    namespace: str = "default",
    container: str = "",
    previous: bool = False,
    tail_lines: int = 200,
    since: str = "",
    context: str = "",
) -> dict[str, Any]:
    """Fetches bounded, redacted logs from a specific live Kubernetes pod/container."""
    args_dict = {
        "pod_name": pod_name,
        "namespace": namespace,
        "container": container,
        "since": since,
        "context": context,
    }
    if err := validate_kubectl_invocation("get_pod_logs", args_dict):
        return _err("invalid_input", err)
    if tail_lines < 1:
        return _err("invalid_input", "tail_lines must be >= 1.")

    capped_tail = min(tail_lines, MAX_TAIL_LINES)
    cmd = [
        "logs",
        pod_name.strip(),
        "-n",
        namespace.strip() or "default",
        f"--tail={capped_tail}",
        "--timestamps=true",
    ]
    if container.strip():
        cmd.extend(["-c", container.strip()])
    if previous:
        cmd.append("--previous")
    if since.strip():
        cmd.extend(["--since", since.strip()])
    result = _run_kubectl(cmd, context=context)
    output = str(result.get("output", "")).strip()
    if result["status"] == "success" and output.startswith(
        "unable to retrieve container logs"
    ):
        # kubectl exits 0 with this text when the kubelet has already removed
        # the container (it keeps only the most recent dead container per pod).
        return _err(
            "not_found",
            f"{output} (The kubelet has already removed this container, so its "
            "logs are gone."
            + (
                " While a pod is in CrashLoopBackOff, the current logs "
                "(previous=False) show the most recent crash.)"
                if previous
                else ")"
            ),
            command=result["command"],
        )
    if result["status"] == "error" and "waiting to start" in result["message"]:
        # The API server answered, so the cluster is reachable: the container
        # has never run (e.g. image pull failure, pending scheduling).
        result["error_type"] = "not_started"
        result["message"] += (
            " (The container has not started, so it has no logs yet. "
            "Call get_pod_events to see why.)"
        )
    return result


def kubectl_logs(
    pod: str,
    namespace: str = "default",
    container: str = "",
    previous: bool = False,
    tail_lines: int = 200,
    since: str = "",
    context: str = "",
) -> dict[str, Any]:
    """Backward-compatible alias for get_pod_logs."""
    return get_pod_logs(
        pod_name=pod,
        namespace=namespace,
        container=container,
        previous=previous,
        tail_lines=tail_lines,
        since=since,
        context=context,
    )


def kubectl_describe(
    resource: str,
    name: str,
    namespace: str = "default",
    context: str = "",
) -> dict[str, Any]:
    """Runs read-only `kubectl describe` on a pod, deployment, node, service, job, pvc, or NetworkPolicy."""
    args_dict = {
        "resource": resource,
        "name": name,
        "namespace": namespace,
        "context": context,
    }
    if err := validate_kubectl_invocation("kubectl_describe", args_dict):
        return _err("invalid_input", err)

    res = resource.strip().lower()
    cmd = ["describe", res, name.strip()]
    if res not in {
        "node",
        "nodes",
        "no",
        "namespace",
        "namespaces",
        "ns",
        "persistentvolume",
        "persistentvolumes",
        "pv",
    }:
        cmd.extend(["-n", namespace.strip() or "default"])
    return _run_kubectl(cmd, context=context)


def kubectl_events(
    namespace: str = "default",
    field_selector: str = "",
    all_namespaces: bool = False,
    context: str = "",
) -> dict[str, Any]:
    """Lists read-only Kubernetes cluster events sorted by creationTimestamp."""
    args_dict = {
        "namespace": namespace,
        "field_selector": field_selector,
        "context": context,
    }
    if err := validate_kubectl_invocation("kubectl_events", args_dict):
        return _err("invalid_input", err)

    cmd = ["get", "events", "--sort-by=.metadata.creationTimestamp"]
    if all_namespaces:
        cmd.append("-A")
    else:
        cmd.extend(["-n", namespace.strip() or "default"])
    if field_selector.strip():
        cmd.extend(["--field-selector", field_selector.strip()])
    return _run_kubectl(cmd, context=context)


# Absolute timestamps instead of relative ages ("25s") so reports can build a
# real timeline. creationTimestamp is always set; lastTimestamp/count can be
# empty for scheduler events.
_POD_EVENT_COLUMNS = ",".join(
    (
        "FIRST_SEEN:.metadata.creationTimestamp",
        "LAST_SEEN:.lastTimestamp",
        "COUNT:.count",
        "TYPE:.type",
        "REASON:.reason",
        "MESSAGE:.message",
    )
)


def get_pod_events(
    pod_name: str,
    namespace: str = "default",
    context: str = "",
) -> dict[str, Any]:
    """Lists the Kubernetes events recorded for one specific pod, oldest first.

    Each row has absolute FIRST_SEEN / LAST_SEEN timestamps (UTC) and a COUNT of
    how many times the event repeated.

    Use this to see why a single pod is unhealthy: scheduling failures, image
    pull errors (ErrImagePull / ImagePullBackOff), failed liveness/readiness
    probes, OOM kills, and BackOff restarts. Use `kubectl_events` instead for
    namespace-wide or cluster-wide events.
    """
    args_dict = {"pod_name": pod_name, "namespace": namespace, "context": context}
    if err := validate_kubectl_invocation("get_pod_events", args_dict):
        return _err("invalid_input", err)
    pod = _strip_kind_prefix(pod_name, ("pod", "pods", "po"))
    if not pod:
        return _err(
            "invalid_input", f"'pod_name' must be a pod name, got {pod_name!r}."
        )

    ns = namespace.strip() or "default"
    cmd = [
        "get",
        "events",
        "-n",
        ns,
        "--field-selector",
        f"involvedObject.kind=Pod,involvedObject.name={pod}",
        "--sort-by=.metadata.creationTimestamp",
        "-o",
        f"custom-columns={_POD_EVENT_COLUMNS}",
    ]
    result = _run_kubectl(cmd, context=context)
    # With custom-columns, kubectl prints only the header row when nothing matches.
    if (
        result["status"] == "success"
        and len(result["output"].strip().splitlines()) <= 1
    ):
        result = {"status": "no_match", "command": result["command"], "output": ""}
    if result["status"] == "no_match":
        result["message"] = (
            f"No events found for pod {pod!r} in namespace {ns!r}. Kubernetes keeps "
            "events for about 1 hour by default, so older events may have expired; "
            "the pod may also not exist (check with kubectl_get)."
        )
    return result


MAX_DEPLOYMENT_REVISIONS = 20
_REPLICASET_COLUMNS = ",".join(
    (
        "NAME:.metadata.name",
        "OWNER:.metadata.ownerReferences[0].name",
        r"REVISION:.metadata.annotations.deployment\.kubernetes\.io/revision",
        "CREATED:.metadata.creationTimestamp",
        "DESIRED:.spec.replicas",
        "READY:.status.readyReplicas",
        "IMAGES:.spec.template.spec.containers[*].image",
    )
)


def _parse_replicaset_rows(output: str, deployment: str) -> list[dict[str, Any]]:
    """Parses `kubectl get rs -o custom-columns` output into per-revision rows."""
    rows: list[dict[str, Any]] = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) != 7 or parts[1] != deployment:
            continue
        name, _, revision, created, desired, ready, images = parts

        def _num(value: str) -> int:
            return int(value) if value.isdigit() else 0

        rows.append(
            {
                "revision": _num(revision),
                "replicaset": name,
                "created": created,
                "desired_replicas": _num(desired),
                "ready_replicas": _num(ready),
                "images": [] if images == "<none>" else images.split(","),
            }
        )
    rows.sort(key=lambda row: row["revision"], reverse=True)
    return rows[:MAX_DEPLOYMENT_REVISIONS]


def get_deployment_history(
    deployment_name: str,
    namespace: str = "default",
    revision: int = 0,
    context: str = "",
) -> dict[str, Any]:
    """Shows a deployment's rollout history to link an incident to a recent change.

    Returns `kubectl rollout history` output plus one row per revision (newest
    first) with its ReplicaSet, creation time, container images and ready
    replica count. The highest revision is the one currently rolled out.
    Pass `revision=N` to get the full pod template (image, command, env, probes,
    resources) of revision N, e.g. to compare the current and previous revision.
    """
    args_dict = {
        "deployment_name": deployment_name,
        "namespace": namespace,
        "revision": revision,
        "context": context,
    }
    if err := validate_kubectl_invocation("get_deployment_history", args_dict):
        return _err("invalid_input", err)
    deployment = _strip_kind_prefix(
        deployment_name, ("deployment", "deployments", "deploy")
    )
    if not deployment:
        return _err(
            "invalid_input",
            f"'deployment_name' must be a deployment name, got {deployment_name!r}.",
        )

    ns = namespace.strip() or "default"
    history_cmd = ["rollout", "history", f"deployment/{deployment}", "-n", ns]
    if revision:
        history_cmd.append(f"--revision={revision}")
    result = _run_kubectl(history_cmd, context=context)
    if result["status"] == "error":
        if "unable to find the specified revision" in result["message"].lower():
            result["error_type"] = "not_found"
            result["message"] = (
                f"Revision {revision} does not exist for deployment {deployment!r}. "
                "Call get_deployment_history without a revision to list them."
            )
        return result

    rs_result = _run_kubectl(
        ["get", "replicasets", "-n", ns, "-o", f"custom-columns={_REPLICASET_COLUMNS}"],
        context=context,
    )
    if rs_result["status"] == "success":
        revisions = _parse_replicaset_rows(rs_result["output"], deployment)
        result["revisions"] = revisions
        if revisions:
            result["current_revision"] = revisions[0]["revision"]
    else:
        result["revisions"] = []
        result["revisions_error"] = rs_result.get("message", "")
    return result


def kubectl_top(
    resource: str = "pods",
    namespace: str = "default",
    all_namespaces: bool = False,
    context: str = "",
) -> dict[str, Any]:
    """Runs read-only `kubectl top` on pods or nodes to check CPU/memory usage."""
    args_dict = {
        "resource": resource,
        "namespace": namespace,
        "context": context,
    }
    if err := validate_kubectl_invocation("kubectl_top", args_dict):
        return _err("invalid_input", err)

    res = resource.strip().lower()
    cmd = ["top", res]
    if res in {"pod", "pods", "po"}:
        if all_namespaces:
            cmd.append("-A")
        else:
            cmd.extend(["-n", namespace.strip() or "default"])
    return _run_kubectl(cmd, context=context)


# One tab-separated line per node. kubectl's jsonpath prints maps and lists
# (labels, taints, conditions, capacity) as JSON, so each field parses on its
# own. `-o json` is avoided: it carries every cached image and gets truncated.
_NODE_FIELDS = (
    "name",
    "labels",
    "unschedulable",
    "taints",
    "conditions",
    "capacity",
    "allocatable",
    "kubelet_version",
    "created",
)
_NODE_ROW = (
    "{.metadata.name}{'\\t'}{.metadata.labels}{'\\t'}{.spec.unschedulable}{'\\t'}"
    "{.spec.taints}{'\\t'}{.status.conditions}{'\\t'}{.status.capacity}{'\\t'}"
    "{.status.allocatable}{'\\t'}{.status.nodeInfo.kubeletVersion}{'\\t'}"
    "{.metadata.creationTimestamp}{'\\n'}"
)
# `kubectl get nodes` returns a List; `kubectl get nodes <name>` one object.
_NODES_JSONPATH = "jsonpath={range .items[*]}" + _NODE_ROW + "{end}"
_ONE_NODE_JSONPATH = "jsonpath=" + _NODE_ROW
# For these conditions "True" is the problem; for Ready, anything but "True" is.
_NODE_PROBLEM_CONDITIONS = frozenset(
    {"MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable"}
)


def _json_field(raw: str, default: Any) -> Any:
    raw = raw.strip()
    if not raw:
        return default
    try:
        return json.loads(raw)
    except ValueError:
        return default


def _parse_node_line(line: str) -> dict[str, Any] | None:
    parts = line.split("\t")
    if len(parts) != len(_NODE_FIELDS) or not parts[0].strip():
        return None
    raw = dict(zip(_NODE_FIELDS, parts, strict=True))
    labels = _json_field(raw["labels"], {})
    roles = sorted(
        key.split("/", 1)[1]
        for key in labels
        if key.startswith("node-role.kubernetes.io/") and "/" in key
    )
    conditions = [
        {
            "type": c.get("type", ""),
            "status": c.get("status", ""),
            "reason": c.get("reason", ""),
            "message": c.get("message", ""),
            "last_transition_time": c.get("lastTransitionTime", ""),
        }
        for c in _json_field(raw["conditions"], [])
        if isinstance(c, dict)
    ]
    problems = [
        c
        for c in conditions
        if (c["type"] == "Ready" and c["status"] != "True")
        or (c["type"] in _NODE_PROBLEM_CONDITIONS and c["status"] == "True")
    ]
    ready = next((c["status"] for c in conditions if c["type"] == "Ready"), "Unknown")
    capacity = _json_field(raw["capacity"], {})
    allocatable = _json_field(raw["allocatable"], {})
    return {
        "name": raw["name"].strip(),
        "roles": roles or ["<none>"],
        "ready": ready,
        "unschedulable": raw["unschedulable"].strip().lower() == "true",
        "taints": [
            f"{t.get('key', '')}{'=' + t['value'] if t.get('value') else ''}:{t.get('effect', '')}"
            for t in _json_field(raw["taints"], [])
            if isinstance(t, dict)
        ],
        "conditions": conditions,
        "problem_conditions": problems,
        "capacity": {k: capacity.get(k, "") for k in ("cpu", "memory", "pods")},
        "allocatable": {k: allocatable.get(k, "") for k in ("cpu", "memory", "pods")},
        "kubelet_version": raw["kubelet_version"].strip(),
        "created": raw["created"].strip(),
    }


def _render_node(node: dict[str, Any]) -> str:
    cond = " ".join(f"{c['type']}={c['status']}" for c in node["conditions"])
    cap, alloc = node["capacity"], node["allocatable"]
    lines = [
        f"{node['name']} roles={','.join(node['roles'])} {cond or 'conditions=unknown'} "
        f"unschedulable={str(node['unschedulable']).lower()} "
        f"taints={','.join(node['taints']) or 'none'} "
        f"allocatable(cpu={alloc['cpu']} memory={alloc['memory']} pods={alloc['pods']}) "
        f"capacity(cpu={cap['cpu']} memory={cap['memory']} pods={cap['pods']}) "
        f"kubelet={node['kubelet_version']} created={node['created']}"
    ]
    for c in node["problem_conditions"]:
        lines.append(
            f"  PROBLEM {c['type']}={c['status']} since={c['last_transition_time']} "
            f"reason={c['reason']} message={c['message']}"
        )
    return "\n".join(lines)


def get_nodes_info(node_name: str = "", context: str = "") -> dict[str, Any]:
    """Reports how many nodes the cluster has and the health of each one.

    Use it for node-level questions and for pods that are Pending, evicted or
    failing on one node: NotReady nodes, MemoryPressure / DiskPressure /
    PIDPressure, NetworkUnavailable, cordoned (unschedulable) nodes, taints
    that block scheduling, and each node's allocatable CPU, memory and pods.
    Leave `node_name` empty for all nodes, or pass one node's name.

    Returns `summary` (total, ready and not-ready nodes, nodes with problem
    conditions, cordoned nodes), one entry per node in `nodes`, and `output`,
    a text view to quote as evidence. Each problem condition has its reason,
    message and last transition time. For live CPU/memory usage use
    `kubectl_top` with resource="nodes"; for requests already allocated on a
    node use `kubectl_describe` with resource="node".
    """
    args_dict = {"node_name": node_name, "context": context}
    if err := validate_kubectl_invocation("get_nodes_info", args_dict):
        return _err("invalid_input", err)
    node = _strip_kind_prefix(node_name, ("node", "nodes", "no"))
    if node is None:
        return _err(
            "invalid_input", f"'node_name' must be a node name, got {node_name!r}."
        )

    cmd = ["get", "nodes"]
    if node:
        cmd.extend([node, "-o", _ONE_NODE_JSONPATH])
    else:
        cmd.extend(["-o", _NODES_JSONPATH])
    result = _run_kubectl(cmd, context=context)
    if result["status"] != "success":
        return result

    lines = [ln for ln in result["output"].splitlines() if ln.strip()]
    nodes = [n for n in (_parse_node_line(ln) for ln in lines) if n]
    if not nodes:
        return _err(
            "unreachable",
            "kubectl returned node data that could not be parsed.",
            command=result["command"],
        )
    not_ready = [n["name"] for n in nodes if n["ready"] != "True"]
    result["summary"] = {
        "total_nodes": len(nodes),
        "ready_nodes": len(nodes) - len(not_ready),
        "not_ready_nodes": not_ready,
        "nodes_with_problem_conditions": [
            n["name"] for n in nodes if n["problem_conditions"]
        ],
        "cordoned_nodes": [n["name"] for n in nodes if n["unschedulable"]],
    }
    if result.get("truncated") or len(nodes) < len(lines):
        result["summary"]["note"] = (
            "Output was truncated or some node rows could not be parsed; "
            "totals cover only the nodes listed."
        )
    result["nodes"] = nodes
    result["output"] = "\n".join(_render_node(n) for n in nodes)
    return result
