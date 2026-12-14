"""Deploys deliberately broken workloads into a throwaway namespace for e2e tests.

Scenarios (all in namespace ``k8s-investigator-e2e``):

* ``config-crash`` pod: logs a missing ``DATABASE_URL`` error and exits 1, so it
  ends up in CrashLoopBackOff with previous-container logs available.
* ``web`` deployment: revision 1 runs fine; revision 2 ("bad rollout") points at
  an image tag that does not exist, so its new pod sits in ImagePullBackOff.

Only this test harness mutates the cluster; the agent's tools stay read-only.

Manual use (e.g. to try the agent by hand or run evals against live pods):

    uv run python -m tests.e2e.cluster up
    uv run python -m tests.e2e.cluster down
"""

from __future__ import annotations

import json
import subprocess
import sys
import time

NAMESPACE = "k8s-investigator-e2e"
CRASH_POD = "config-crash"
DEPLOYMENT = "web"
GOOD_IMAGE = "busybox:1.36"
BAD_IMAGE = "busybox:1.36-does-not-exist"
CRASH_LOG_LINE = "ERROR required environment variable DATABASE_URL is not set"

_CRASH_POD_MANIFEST = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": CRASH_POD, "namespace": NAMESPACE},
    "spec": {
        "restartPolicy": "Always",
        "containers": [
            {
                "name": "payment-worker",
                "image": GOOD_IMAGE,
                "command": [
                    "sh",
                    "-c",
                    "echo 'INFO starting payment-worker v2.3'; "
                    f"echo '{CRASH_LOG_LINE}'; "
                    "echo 'FATAL configuration invalid, exiting with code 1'; "
                    "exit 1",
                ],
            }
        ],
    },
}


def _deployment_manifest(image: str, change_cause: str) -> dict:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": DEPLOYMENT,
            "namespace": NAMESPACE,
            "annotations": {"kubernetes.io/change-cause": change_cause},
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": DEPLOYMENT}},
            "template": {
                "metadata": {"labels": {"app": DEPLOYMENT}},
                "spec": {
                    "containers": [
                        {
                            "name": "web",
                            "image": image,
                            "command": ["sh", "-c", "echo 'web ready'; sleep 3600"],
                        }
                    ]
                },
            },
        },
    }


def _kubectl(*args: str, stdin: str | None = None, timeout: int = 60) -> str:
    proc = subprocess.run(
        ["kubectl", *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _apply(manifest: dict) -> None:
    _kubectl("apply", "-f", "-", stdin=json.dumps(manifest))


def cluster_available() -> bool:
    try:
        _kubectl("get", "--raw", "/readyz", timeout=15)
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        return False
    return True


def _wait_for(description: str, check, timeout: int = 180) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(3)
    raise TimeoutError(f"Timed out after {timeout}s waiting for {description}.")


def _crash_pod_restarted() -> bool:
    out = _kubectl(
        "get",
        "pod",
        CRASH_POD,
        "-n",
        NAMESPACE,
        "-o",
        "jsonpath={.status.containerStatuses[0].restartCount}",
    )
    return out.strip().isdigit() and int(out) >= 1


def _bad_rollout_pulling() -> bool:
    out = _kubectl(
        "get",
        "pods",
        "-n",
        NAMESPACE,
        "-l",
        f"app={DEPLOYMENT}",
        "-o",
        "jsonpath={.items[*].status.containerStatuses[*].state.waiting.reason}",
    )
    return any(r in out for r in ("ErrImagePull", "ImagePullBackOff"))


def up() -> None:
    """Creates the namespace and both scenarios, then waits until they are broken.

    Any leftover namespace is deleted first so revision numbers always start at 1.
    """
    down()
    _apply({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}})
    _apply(_CRASH_POD_MANIFEST)

    _apply(_deployment_manifest(GOOD_IMAGE, "initial release of web"))
    _kubectl(
        "rollout", "status", f"deployment/{DEPLOYMENT}", "-n", NAMESPACE,
        "--timeout=180s", timeout=200,
    )  # fmt: skip
    _apply(_deployment_manifest(BAD_IMAGE, "upgrade web base image"))

    _wait_for("config-crash to restart at least once", _crash_pod_restarted)
    _wait_for("web revision 2 to fail pulling its image", _bad_rollout_pulling)


def down() -> None:
    """Deletes the whole e2e namespace."""
    _kubectl(
        "delete", "namespace", NAMESPACE, "--ignore-not-found", "--wait=true",
        timeout=180,
    )  # fmt: skip


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action == "up":
        up()
        print(f"Scenarios ready in namespace {NAMESPACE}.")
    elif action == "down":
        down()
        print(f"Deleted namespace {NAMESPACE}.")
    else:
        sys.exit("usage: python -m tests.e2e.cluster up|down")
