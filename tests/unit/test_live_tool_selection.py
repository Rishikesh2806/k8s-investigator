"""The investigator uses remote MCP tools when K8S_MCP_URL is set, local kubectl otherwise."""

from __future__ import annotations

from google.adk.tools.mcp_tool import McpToolset

from app import agent


def test_local_kubectl_tools_without_mcp_url(monkeypatch):
    monkeypatch.delenv("K8S_MCP_URL", raising=False)
    assert agent._live_cluster_tools() == agent.LIVE_CLUSTER_TOOLS


def test_mcp_toolset_with_url_and_bearer_header(monkeypatch):
    monkeypatch.setenv("K8S_MCP_URL", "http://203.0.113.7/")
    monkeypatch.setenv("K8S_MCP_TOKEN", "secret-token")
    (toolset,) = agent._live_cluster_tools()
    assert isinstance(toolset, McpToolset)
    assert toolset._connection_params.url == "http://203.0.113.7/mcp"
    assert set(toolset.tool_filter) == {t.__name__ for t in agent.LIVE_CLUSTER_TOOLS}
    assert toolset._header_provider(None) == {"Authorization": "Bearer secret-token"}
