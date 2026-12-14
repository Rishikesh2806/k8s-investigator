"""When the MCP server is unreachable the agent still gets its tools, as errors.

Regression for a live finding: with the MCP server rejecting calls, the
investigator ran with no cluster tools and the model concluded "the deployment
does not exist" without any evidence.
"""

import pytest
from google.adk.tools.mcp_tool.mcp_session_manager import StreamableHTTPConnectionParams

from app.agent import LIVE_CLUSTER_TOOLS
from app.mcp_tools import ResilientMcpToolset


@pytest.mark.asyncio
async def test_unreachable_server_yields_error_stubs_with_same_signatures():
    toolset = ResilientMcpToolset(
        fallback_tools=LIVE_CLUSTER_TOOLS,
        # Nothing listens on port 9 (discard): the connection is refused.
        connection_params=StreamableHTTPConnectionParams(
            url="http://127.0.0.1:9/mcp", timeout=2
        ),
        tool_filter=[t.__name__ for t in LIVE_CLUSTER_TOOLS],
    )
    tools = await toolset.get_tools()
    assert sorted(t.name for t in tools) == sorted(
        t.__name__ for t in LIVE_CLUSTER_TOOLS
    )

    by_name = {t.name: t for t in tools}
    # Same arguments as the real tool, so the model's calls stay valid.
    decl = by_name["get_pod_logs"]._get_declaration()
    assert "pod_name" in decl.parameters_json_schema["properties"] or "pod_name" in str(
        decl
    )

    result = await by_name["kubectl_get"].run_async(
        args={"resource": "pods"}, tool_context=None
    )
    assert result["status"] == "error"
    assert result["error_type"] == "unreachable"
    assert "do not guess" in result["message"]
