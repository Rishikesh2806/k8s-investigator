"""Live-cluster checks of each read-only tool against the e2e scenarios (no model calls)."""

from __future__ import annotations

import re

from app.tools import (
    get_deployment_history,
    get_nodes_info,
    get_pod_events,
    get_pod_logs,
    kubectl_describe,
    kubectl_get,
)
from tests.e2e import cluster


def _bad_rollout_pod(namespace: str) -> str:
    out = cluster._kubectl(
        "get",
        "pods",
        "-n",
        namespace,
        "-l",
        f"app={cluster.DEPLOYMENT}",
        "-o",
        "jsonpath={range .items[*]}{.metadata.name}"
        "{' '}{.spec.containers[0].image}{'\\n'}{end}",
    )
    for line in out.splitlines():
        name, _, image = line.partition(" ")
        if image == cluster.BAD_IMAGE:
            return name
    raise AssertionError(f"No pod running {cluster.BAD_IMAGE}:\n{out}")


def test_get_pod_logs_current_and_previous(live_cluster: str) -> None:
    current = get_pod_logs(cluster.CRASH_POD, namespace=live_cluster)
    previous = get_pod_logs(cluster.CRASH_POD, namespace=live_cluster, previous=True)
    # While in CrashLoopBackOff the current (dead) container holds the crash.
    assert current["status"] == "success", current
    assert cluster.CRASH_LOG_LINE in current["output"]
    # The kubelet keeps only the newest dead container, so after a couple of
    # restarts the previous one is gone: that must be a clean not_found, never
    # a "success" whose output is kubectl's error text.
    if previous["status"] == "success":
        assert cluster.CRASH_LOG_LINE in previous["output"]
    else:
        assert previous["error_type"] == "not_found", previous


def test_get_pod_logs_reports_not_started(live_cluster: str) -> None:
    res = get_pod_logs(_bad_rollout_pod(live_cluster), namespace=live_cluster)
    assert res["status"] == "error"
    assert res["error_type"] == "not_started", res


def test_get_pod_logs_missing_pod(live_cluster: str) -> None:
    res = get_pod_logs("no-such-pod", namespace=live_cluster)
    assert res["error_type"] == "not_found", res


def test_get_pod_events_crashloop(live_cluster: str) -> None:
    res = get_pod_events(cluster.CRASH_POD, namespace=live_cluster)
    assert res["status"] == "success", res
    assert "BackOff" in res["output"]
    # Only events for this pod are returned.
    assert f"pod/{cluster.DEPLOYMENT}-" not in res["output"]


def test_get_pod_events_image_pull_failure(live_cluster: str) -> None:
    res = get_pod_events(
        f"pod/{_bad_rollout_pod(live_cluster)}", namespace=live_cluster
    )
    assert res["status"] == "success", res
    assert cluster.BAD_IMAGE in res["output"]
    assert "Failed" in res["output"]


def test_get_pod_events_unknown_pod(live_cluster: str) -> None:
    res = get_pod_events("no-such-pod", namespace=live_cluster)
    assert res["status"] == "no_match", res


def test_get_deployment_history(live_cluster: str) -> None:
    res = get_deployment_history(cluster.DEPLOYMENT, namespace=live_cluster)
    assert res["status"] == "success", res
    assert "initial release of web" in res["output"]
    assert "upgrade web base image" in res["output"]
    assert res["current_revision"] == 2
    newest, oldest = res["revisions"]
    assert newest["revision"] == 2 and newest["images"] == [cluster.BAD_IMAGE]
    assert newest["ready_replicas"] == 0
    assert oldest["revision"] == 1 and oldest["images"] == [cluster.GOOD_IMAGE]
    assert oldest["ready_replicas"] == 1

    rev2 = get_deployment_history(
        cluster.DEPLOYMENT, namespace=live_cluster, revision=2
    )
    assert rev2["status"] == "success", rev2
    assert cluster.BAD_IMAGE in rev2["output"]

    missing_rev = get_deployment_history(
        cluster.DEPLOYMENT, namespace=live_cluster, revision=99
    )
    assert missing_rev["error_type"] == "not_found", missing_rev

    missing = get_deployment_history("no-such-deploy", namespace=live_cluster)
    assert missing["error_type"] == "not_found", missing


def test_existing_tools_see_scenarios(live_cluster: str) -> None:
    pods = kubectl_get("pods", namespace=live_cluster)
    assert pods["status"] == "success"
    assert cluster.CRASH_POD in pods["output"]
    described = kubectl_describe("pod", cluster.CRASH_POD, namespace=live_cluster)
    assert described["status"] == "success"
    assert re.search(r"Exit Code:\s+1", described["output"])


def test_get_nodes_info_live(live_cluster: str) -> None:
    expected = cluster._kubectl("get", "nodes", "-o", "name").split()
    res = get_nodes_info()
    assert res["status"] == "success", res
    assert res["summary"]["total_nodes"] == len(expected)
    assert {f"node/{n['name']}" for n in res["nodes"]} == set(expected)
    first = res["nodes"][0]
    assert first["ready"] in {"True", "False", "Unknown"}
    assert first["allocatable"]["cpu"] and first["kubelet_version"].startswith("v")
    one = get_nodes_info(first["name"])
    assert one["summary"]["total_nodes"] == 1
    assert get_nodes_info("no-such-node")["error_type"] == "not_found"
