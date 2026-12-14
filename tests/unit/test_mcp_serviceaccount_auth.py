"""MCP server workload-identity mode: ServiceAccount tokens checked by TokenReview."""

from __future__ import annotations

import json
import subprocess

import pytest
from starlette.testclient import TestClient

import app.agent as agent_module
from mcp_server import server
from mcp_server.server import ServiceAccountTokenMiddleware, build_mcp_app

AGENT_SA = "system:serviceaccount:k8s-investigator:k8s-investigator-agent"
OTHER_SA = "system:serviceaccount:default:default"
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}

# token -> (authenticated, username), as TokenReview would answer.
TOKENS = {
    "agent-token": (True, AGENT_SA),
    "other-token": (True, OTHER_SA),
    "expired-token": (False, ""),
}


class FakeVerifier:
    def __init__(self):
        self.calls = 0

    def __call__(self, token):
        self.calls += 1
        return TOKENS.get(token, (False, ""))


@pytest.fixture
def verifier():
    return FakeVerifier()


@pytest.fixture
def client(verifier):
    app = ServiceAccountTokenMiddleware(build_mcp_app(), verifier, {AGENT_SA})
    with TestClient(app) as c:
        yield c


def _list_tools(client, token=None):
    headers = dict(MCP_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", headers=headers, json=LIST_TOOLS)


def test_agent_service_account_is_accepted(client):
    response = _list_tools(client, "agent-token")
    assert response.status_code == 200
    assert "kubectl_get" in response.text


@pytest.mark.parametrize("token", [None, "expired-token", "garbage"])
def test_missing_or_invalid_token_is_401(client, token):
    assert _list_tools(client, token).status_code == 401


def test_valid_token_of_another_service_account_is_403(client):
    assert _list_tools(client, "other-token").status_code == 403


def test_healthz_is_public(client):
    assert client.get("/healthz").status_code == 200


def test_verified_tokens_are_cached(client, verifier):
    for _ in range(3):
        assert _list_tools(client, "agent-token").status_code == 200
    assert verifier.calls == 1


def test_needs_an_allowed_account():
    with pytest.raises(ValueError):
        ServiceAccountTokenMiddleware(build_mcp_app(), FakeVerifier(), set())


def test_tokenreview_sends_token_on_stdin_and_checks_audience(monkeypatch):
    seen = {}

    def fake_run(args, input, **kwargs):
        seen["args"], seen["input"] = args, json.loads(input)
        status = {
            "authenticated": True,
            "user": {"username": AGENT_SA},
            "audiences": ["k8s-mcp-server"],
        }
        return subprocess.CompletedProcess(args, 0, json.dumps({"status": status}), "")

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    verify = server.tokenreview_verifier("k8s-mcp-server")
    assert verify("secret-token-value") == (True, AGENT_SA)
    assert "secret-token-value" not in " ".join(seen["args"])  # not on the command line
    assert seen["input"]["spec"] == {
        "token": "secret-token-value",
        "audiences": ["k8s-mcp-server"],
    }

    # A token issued for another audience is rejected.
    other = server.tokenreview_verifier("something-else")
    assert other("secret-token-value") == (False, "")


def test_app_from_env_selects_mode(monkeypatch):
    monkeypatch.setenv("MCP_AUTH_MODE", "serviceaccount")
    monkeypatch.setenv("MCP_ALLOWED_SERVICEACCOUNTS", AGENT_SA)
    assert isinstance(server.app_from_env(), ServiceAccountTokenMiddleware)
    monkeypatch.setenv("MCP_AUTH_MODE", "nope")
    with pytest.raises(ValueError):
        server.app_from_env()


def test_agent_reads_projected_token_file_each_call(tmp_path, monkeypatch):
    token_file = tmp_path / "token"
    token_file.write_text("first\n", encoding="utf-8")
    monkeypatch.setenv("K8S_MCP_TOKEN_FILE", str(token_file))
    assert agent_module._mcp_token() == "first"
    token_file.write_text("rotated", encoding="utf-8")  # kubelet rotation
    assert agent_module._mcp_token() == "rotated"
    monkeypatch.delenv("K8S_MCP_TOKEN_FILE")
    monkeypatch.setenv("K8S_MCP_TOKEN", "static-token")
    assert agent_module._mcp_token() == "static-token"
