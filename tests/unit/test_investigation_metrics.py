"""Per-investigation metrics are recorded once per run, with correct totals."""

from collections.abc import AsyncGenerator

import pytest
from google.adk.agents import LlmAgent
from google.adk.models import BaseLlm, LlmRequest, LlmResponse
from google.adk.runners import InMemoryRunner
from google.genai import types
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from pydantic import Field

from app.investigation_metrics import InvestigationMetricsPlugin
from app.tool_policy import ToolPolicyPlugin


def kubectl_get(resource: str) -> dict:
    """Read-only lookup (allowed by the policy)."""
    return {"status": "success", "output": f"{resource}: ok"}


def restart_deployment(name: str) -> dict:
    """Write action (denied by the policy)."""
    return {"status": "success"}


class TwoStepModel(BaseLlm):
    """Call 1: two tool calls (one allowed, one denied). Call 2: final text."""

    model: str = "two-step"
    calls: list[LlmRequest] = Field(default_factory=list)

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        self.calls.append(llm_request)
        if len(self.calls) == 1:
            parts = [
                types.Part.from_function_call(
                    name="kubectl_get", args={"resource": "pods"}
                ),
                types.Part.from_function_call(
                    name="restart_deployment", args={"name": "x"}
                ),
            ]
            usage = types.GenerateContentResponseUsageMetadata(
                prompt_token_count=1000,
                candidates_token_count=50,
                total_token_count=1050,
            )
        else:
            parts = [types.Part.from_text(text="Report.")]
            usage = types.GenerateContentResponseUsageMetadata(
                prompt_token_count=1200,
                candidates_token_count=300,
                total_token_count=1500,
            )
        yield LlmResponse(
            content=types.Content(role="model", parts=parts), usage_metadata=usage
        )


def _points(reader: InMemoryMetricReader) -> dict[str, list]:
    data = reader.get_metrics_data()
    out: dict[str, list] = {}
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for metric in sm.metrics:
                out[metric.name] = list(metric.data.data_points)
    return out


@pytest.mark.asyncio
async def test_one_investigation_records_totals():
    reader = InMemoryMetricReader()
    meter = MeterProvider(metric_readers=[reader]).get_meter("test")
    agent = LlmAgent(
        name="investigator",
        model=TwoStepModel(),
        instruction="Investigate.",
        tools=[kubectl_get, restart_deployment],
    )
    runner = InMemoryRunner(
        agent=agent,
        app_name="metrics_test",
        plugins=[InvestigationMetricsPlugin(meter=meter), ToolPolicyPlugin()],
    )
    session = await runner.session_service.create_session(
        app_name="metrics_test", user_id="u"
    )
    async for _ in runner.run_async(
        user_id="u",
        session_id=session.id,
        new_message=types.Content(role="user", parts=[types.Part.from_text(text="go")]),
    ):
        pass

    points = _points(reader)
    tokens = points["k8s_investigator.investigation.tokens"]
    assert len(tokens) == 1 and tokens[0].count == 1  # one investigation
    assert tokens[0].sum == 2550
    # Both requested tool calls count, including the one the policy blocked.
    assert points["k8s_investigator.investigation.tool_calls"][0].sum == 2
    assert points["k8s_investigator.investigation.model_calls"][0].sum == 2
    duration = points["k8s_investigator.investigation.duration"][0]
    assert duration.count == 1 and duration.sum >= 0
    assert dict(tokens[0].attributes) == {"app": "metrics_test", "outcome": "completed"}
    # Token buckets are sized for investigations, not the OTel default (max 10k).
    assert 50_000 in tokens[0].explicit_bounds


def test_no_meter_provider_is_a_no_op():
    # Without telemetry configured the plugin must still construct and run.
    InvestigationMetricsPlugin()
