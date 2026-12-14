"""MCP server: bearer-token auth and the exposed tool list."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from mcp_server.server import build_app

TOKEN = "t" * 40
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
LIST_TOOLS = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}


@pytest.fixture
def client():
    with TestClient(build_app(TOKEN)) as c:
        yield c


def test_short_token_refused():
    with pytest.raises(ValueError):
        build_app("too-short")


def test_healthz_needs_no_token(client):
    assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize(
    "auth", [None, "Bearer wrong-token-" + "x" * 30, TOKEN, f"Basic {TOKEN}"]
)
def test_mcp_rejects_missing_or_wrong_token(client, auth):
    headers = dict(MCP_HEADERS)
    if auth:
        headers["Authorization"] = auth
    resp = client.post("/mcp", json=INIT, headers=headers)
    assert resp.status_code == 401


def test_mcp_lists_only_read_only_tools(client):
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {TOKEN}"}
    assert client.post("/mcp", json=INIT, headers=headers).status_code == 200
    resp = client.post("/mcp", json=LIST_TOOLS, headers=headers)
    assert resp.status_code == 200
    names = {tool["name"] for tool in resp.json()["result"]["tools"]}
    assert names == {
        "get_pod_logs",
        "get_pod_events",
        "get_deployment_history",
        "get_nodes_info",
        "kubectl_get",
        "kubectl_describe",
        "kubectl_events",
        "kubectl_top",
    }
