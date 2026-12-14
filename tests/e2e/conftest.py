"""Fixtures for live-cluster end-to-end tests.

These tests need a reachable cluster in the active kubeconfig context (e.g.
`minikube start`) and are skipped otherwise. Set KEEP_E2E_NAMESPACE=1 to leave
the scenarios running after the tests for manual inspection.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from dotenv import load_dotenv

from tests.e2e import cluster

# Agent tests call the model, which is configured in .env.
load_dotenv()


@pytest.fixture(scope="session")
def live_cluster() -> Iterator[str]:
    if not cluster.cluster_available():
        pytest.skip("No reachable Kubernetes cluster (try `minikube start`).")
    cluster.up()
    yield cluster.NAMESPACE
    if not os.environ.get("KEEP_E2E_NAMESPACE"):
        cluster.down()
