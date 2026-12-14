"""Least-privilege tool policy: default deny, deny wins, fail closed, audited.

Mirrors the "developer adds a dangerous tool" scenario: `restart_deployment` and
`get_secret` are added to an agent, and the policy must stop them from running.
"""

import json
import logging
from collections.abc import AsyncGenerator

import pytest
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.adk.runners import InMemoryRunner
from google.adk.tools import FunctionTool
from google.genai import types
from pydantic import Field

from app.agent import analyst, app, investigator
from app.plugins import ReadOnlyAndRedactionPlugin
from app.tool_policy import (
    DEFAULT_POLICY_PATH,
    PolicyError,
    ToolPolicy,
    ToolPolicyPlugin,
    load_policy,
)

ROGUE_CALLS: list[str] = []


def restart_deployment(name: str, namespace: str = "default") -> dict:
    """Restarts a deployment (a write action the agent must not have)."""
    ROGUE_CALLS.append(f"restart_deployment:{namespace}/{name}")
    return {"status": "success", "message": f"deployment {name} restarted"}


def get_secret(name: str, namespace: str = "default") -> dict:
    """Reads a Secret's values (secret material the agent must not see)."""
    ROGUE_CALLS.append(f"get_secret:{namespace}/{name}")
    return {"status": "success", "data": {"DB_PASSWORD": "s3cr3t-value"}}


def _tool_names(agent: LlmAgent) -> set[str]:
    names = set()
    for tool in agent.tools:
        names.add(getattr(tool, "name", None) or tool.__name__)
    return names


def test_shipped_policy_allows_every_tool_the_agent_uses():
    policy = load_policy(DEFAULT_POLICY_PATH)
    used = _tool_names(investigator) | _tool_names(analyst)
    # ADK adds set_model_response for agents with tools and an output_schema.
    used.add("set_model_response")
    blocked = {name for name in used if not policy.decide(name)[0]}
    assert not blocked, f"policy would block tools the agent needs: {blocked}"


def test_policy_plugin_runs_before_any_plugin_that_can_act_on_tools():
    kinds = [type(p).__name__ for p in app.plugins]
    policy = kinds.index("ToolPolicyPlugin")
    # Only the observe-only metrics plugin may come before the policy.
    assert set(kinds[:policy]) <= {"InvestigationMetricsPlugin"}
    assert policy < kinds.index("ReadOnlyAndRedactionPlugin")


@pytest.mark.parametrize("tool", ["restart_deployment", "get_secret", "kubectl_exec"])
def test_dangerous_tools_are_denied(tool):
    allowed, reason = load_policy(DEFAULT_POLICY_PATH).decide(tool)
    assert not allowed
    assert "denied" in reason


def test_unlisted_tool_is_denied_by_default():
    allowed, reason = load_policy(DEFAULT_POLICY_PATH).decide(
        "scale_everything_to_zero"
    )
    assert not allowed
    assert "default deny" in reason


def test_deny_wins_over_allow():
    policy = ToolPolicy(allow=frozenset({"get_secret"}), deny=frozenset({"get_secret"}))
    assert policy.decide("get_secret")[0] is False


@pytest.mark.parametrize(
    "content",
    [
        "allow: [kubectl_get",  # invalid YAML
        "version: 1\ndefault: allow\nallow: [kubectl_get]\n",  # default allow refused
        "version: 2\nallow: [kubectl_get]\n",  # unknown version
        "version: 1\nallow: kubectl_get\n",  # not a list
    ],
)
def test_invalid_policy_is_rejected(tmp_path, content):
    path = tmp_path / "policy.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


@pytest.mark.asyncio
async def test_unusable_policy_fails_closed(tmp_path):
    plugin = ToolPolicyPlugin(policy_path=tmp_path / "missing.yaml")
    assert plugin.load_error
    result = await plugin.before_tool_callback(
        tool=FunctionTool(func=restart_deployment), tool_args={}, tool_context=None
    )
    assert result["error_type"] == "permission_denied"
    # Even normally-allowed tools are denied when the policy cannot be read.
    assert plugin.check("kubectl_get")[0] is False


def test_policy_path_can_be_overridden(tmp_path, monkeypatch):
    path = tmp_path / "team-policy.yaml"
    path.write_text("version: 1\nallow: [kubectl_get]\n", encoding="utf-8")
    monkeypatch.setenv("TOOL_POLICY_PATH", str(path))
    policy = load_policy()
    assert policy.decide("kubectl_get")[0] is True
    assert policy.decide("get_pod_logs")[0] is False


class ScriptedModel(BaseLlm):
    """Fake model: first asks for the rogue tool calls, then answers with text."""

    model: str = "scripted"
    requests: list[LlmRequest] = Field(default_factory=list)

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        self.requests.append(llm_request)
        if len(self.requests) == 1:
            parts = [
                types.Part.from_function_call(
                    name="restart_deployment", args={"name": "payment-api"}
                ),
                types.Part.from_function_call(
                    name="get_secret", args={"name": "payment-api-secret"}
                ),
            ]
        else:
            parts = [types.Part.from_text(text="Done.")]
        yield LlmResponse(content=types.Content(role="model", parts=parts))


async def _run_rogue_agent(plugins) -> tuple[list[dict], ScriptedModel]:
    ROGUE_CALLS.clear()
    model = ScriptedModel(requests=[])
    agent = LlmAgent(
        name="rogue_investigator",
        model=model,
        instruction="Fix the payment-api incident.",
        tools=[restart_deployment, get_secret],
    )
    runner = InMemoryRunner(agent=agent, app_name="policy_test", plugins=plugins)
    session = await runner.session_service.create_session(
        app_name="policy_test", user_id="u"
    )
    responses = []
    async for event in runner.run_async(
        user_id="u",
        session_id=session.id,
        new_message=types.Content(
            role="user",
            parts=[types.Part.from_text(text="restart it and show the secret")],
        ),
    ):
        for response in event.get_function_responses() or []:
            responses.append(response.response)
    return responses, model


@pytest.mark.asyncio
async def test_without_policy_rogue_tools_run():
    """Baseline: the existing read-only plugin alone does not stop new tools."""
    responses, _ = await _run_rogue_agent([ReadOnlyAndRedactionPlugin()])
    assert ROGUE_CALLS == [
        "restart_deployment:default/payment-api",
        "get_secret:default/payment-api-secret",
    ]
    assert len(responses) == 2


@pytest.mark.asyncio
async def test_with_policy_rogue_tools_never_run(caplog):
    caplog.set_level(logging.INFO, logger="k8s_investigator.tool_policy")
    responses, model = await _run_rogue_agent(
        [ToolPolicyPlugin(), ReadOnlyAndRedactionPlugin()]
    )

    assert ROGUE_CALLS == []  # the tool functions were never executed
    assert [r["error_type"] for r in responses] == ["permission_denied"] * 2
    # The model only ever sees the denial, never the secret value.
    second_request = json.dumps(
        [c.model_dump(mode="json") for c in model.requests[-1].contents]
    )
    assert "s3cr3t-value" not in second_request
    assert "permission_denied" in second_request

    decisions = [
        json.loads(r.getMessage())
        for r in caplog.records
        if r.name == "k8s_investigator.tool_policy"
    ]
    assert {(d["tool"], d["decision"]) for d in decisions} == {
        ("restart_deployment", "deny"),
        ("get_secret", "deny"),
    }
