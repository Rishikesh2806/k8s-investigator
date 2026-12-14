"""MCP toolset that never leaves the agent without its cluster tools.

If the MCP server cannot be reached (down, wrong URL, auth failure), ADK would
otherwise either fail the run or, as seen in a live test, run the investigator
with no cluster tools at all, and the model then guessed ("the deployment does
not exist"). Instead, the agent gets the same 8 tools, each returning an
explicit `unreachable` error, which the instructions require it to report as a
data gap rather than guess around.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Callable
from typing import Any

from google.adk.tools import BaseTool, FunctionTool
from google.adk.tools.mcp_tool import McpToolset

logger = logging.getLogger(__name__)


def unreachable_stub(fn: Callable[..., Any], reason: str) -> FunctionTool:
    """A tool with `fn`'s name, docs and arguments that only reports `reason`."""

    @functools.wraps(fn)
    def stub(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "status": "error",
            "error_type": "unreachable",
            "message": (
                f"The cluster could not be queried: {reason}. No live data is "
                "available. Report this as a data gap; do not guess the cluster state."
            ),
        }

    return FunctionTool(func=stub)


class ResilientMcpToolset(McpToolset):
    def __init__(
        self, *, fallback_tools: list[Callable[..., Any]], **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self._fallback_tools = fallback_tools

    async def get_tools(self, readonly_context=None) -> list[BaseTool]:
        try:
            return await super().get_tools(readonly_context)
        except Exception as exc:  # any connection, auth or protocol failure
            reason = f"MCP server unavailable ({type(exc).__name__})"
            logger.error("Using unreachable stubs for cluster tools: %s", exc)
            return [unreachable_stub(fn, reason) for fn in self._fallback_tools]
