"""Runner-wide ADK safety plugins enforcing read-only kubectl calls and secret redaction."""

from __future__ import annotations

from typing import Any

from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import BaseTool, ToolContext

from app.redaction import redact_structure
from app.tools import validate_kubectl_invocation


class ReadOnlyAndRedactionPlugin(BasePlugin):
    """Enforces read-only kubectl validation before tool calls and redacts secrets after."""

    def __init__(self, name: str = "read_only_and_redaction_plugin") -> None:
        super().__init__(name=name)

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        if error_msg := validate_kubectl_invocation(tool.name, tool_args):
            return {
                "status": "error",
                "error_type": "invalid_input",
                "message": f"Blocked by ReadOnlyAndRedactionPlugin: {error_msg}",
            }
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not isinstance(result, dict):
            return None
        return redact_structure(result)
