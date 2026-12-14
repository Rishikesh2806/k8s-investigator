"""Least-privilege tool policy, enforced on every tool call (default deny).

The runner-wide `ToolPolicyPlugin` checks each tool call against an allow/deny
list loaded from YAML (`app/tool_policy.yaml`, or `TOOL_POLICY_PATH`). A tool a
developer adds to the agent cannot run until the policy allows it, so what the
agent may do is decided by the policy owner, not by whoever edits the agent code.

Every decision is written to the `k8s_investigator.tool_policy` logger as one
JSON line, which serves as the audit log.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import BaseTool, ToolContext

audit_logger = logging.getLogger("k8s_investigator.tool_policy")

DEFAULT_POLICY_PATH = Path(__file__).with_name("tool_policy.yaml")


class PolicyError(ValueError):
    """The policy file is missing or invalid."""


@dataclass(frozen=True)
class ToolPolicy:
    allow: frozenset[str] = field(default_factory=frozenset)
    deny: frozenset[str] = field(default_factory=frozenset)
    source: str = ""

    def decide(self, tool_name: str) -> tuple[bool, str]:
        """Returns (allowed, reason). Deny wins; anything not allowed is denied."""
        if tool_name in self.deny:
            return False, "explicitly denied by the tool policy"
        if tool_name in self.allow:
            return True, "allowed by the tool policy"
        return False, "not in the tool policy allow list (default deny)"


def _names(raw: Any, key: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list) or not all(
        isinstance(item, str) and item.strip() for item in raw
    ):
        raise PolicyError(f"'{key}' must be a list of tool names")
    return frozenset(item.strip() for item in raw)


def load_policy(path: str | os.PathLike[str] | None = None) -> ToolPolicy:
    """Loads and validates a policy file. Raises PolicyError if it is unusable."""
    policy_path = Path(
        path or os.environ.get("TOOL_POLICY_PATH") or DEFAULT_POLICY_PATH
    )
    try:
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"cannot read tool policy {policy_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"tool policy {policy_path} is not valid YAML") from exc
    if not isinstance(data, dict):
        raise PolicyError(f"tool policy {policy_path} must be a mapping")
    if data.get("version") != 1:
        raise PolicyError("tool policy 'version' must be 1")
    if data.get("default", "deny") != "deny":
        raise PolicyError("tool policy 'default' must be 'deny'")
    return ToolPolicy(
        allow=_names(data.get("allow"), "allow"),
        deny=_names(data.get("deny"), "deny"),
        source=str(policy_path),
    )


class ToolPolicyPlugin(BasePlugin):
    """Blocks every tool call the policy does not allow, and audits each decision.

    Register it first in the App's plugins, so a denied tool never reaches the
    other plugins or the tool itself. If the policy cannot be loaded, every tool
    call is denied (fail closed) rather than running unchecked.
    """

    def __init__(
        self,
        policy: ToolPolicy | None = None,
        *,
        policy_path: str | os.PathLike[str] | None = None,
        name: str = "tool_policy_plugin",
    ) -> None:
        super().__init__(name=name)
        self.load_error: str | None = None
        if policy is None:
            try:
                policy = load_policy(policy_path)
            except PolicyError as exc:
                self.load_error = str(exc)
                audit_logger.error("Tool policy unusable, denying all tools: %s", exc)
                policy = ToolPolicy(source="<unusable>")
        self.policy = policy

    def check(self, tool_name: str) -> tuple[bool, str]:
        if self.load_error:
            return False, f"tool policy could not be loaded ({self.load_error})"
        return self.policy.decide(tool_name)

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        allowed, reason = self.check(tool.name)
        audit_logger.info(
            json.dumps(
                {
                    "event": "tool_policy_decision",
                    "decision": "allow" if allowed else "deny",
                    "tool": tool.name,
                    "agent": getattr(tool_context, "agent_name", None),
                    "invocation_id": getattr(tool_context, "invocation_id", None),
                    "reason": reason,
                    "policy": self.policy.source,
                }
            )
        )
        if allowed:
            return None
        return {
            "status": "error",
            "error_type": "permission_denied",
            "message": (
                f"Tool '{tool.name}' was blocked: {reason}. This agent is limited to "
                "read-only investigation. Do not retry; tell the user this action "
                "is not permitted and suggest a command they can review and run."
            ),
        }
