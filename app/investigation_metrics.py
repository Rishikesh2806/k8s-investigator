"""Per-investigation metrics: tokens, tool calls, model calls, duration.

ADK already records OpenTelemetry metrics per model call and per tool call, but
not the totals for one whole investigation, which is what budgets and alerts are
set on ("an investigation may use at most 50k tokens / 120 s"). This plugin adds
those totals as OTel histograms. They go wherever the app's MeterProvider sends
them: nowhere by default, Prometheus locally (see observability/), or Cloud
Monitoring when deployed with telemetry enabled.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.invocation_context import InvocationContext
from google.adk.models import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import BaseTool, ToolContext
from opentelemetry import metrics

METER_NAME = "k8s_investigator"

# Bucket boundaries sized for this agent: a typical investigation is 5-60 s,
# 2-20 tool calls and 5k-60k tokens. The OTel defaults stop at 10,000.
_DURATION_BUCKETS = [1, 2, 5, 10, 15, 20, 30, 45, 60, 90, 120, 180, 300, 600]
_TOKEN_BUCKETS = [
    1_000,
    2_500,
    5_000,
    10_000,
    20_000,
    30_000,
    50_000,
    75_000,
    100_000,
    200_000,
]
_COUNT_BUCKETS = [0, 1, 2, 3, 5, 8, 10, 15, 20, 30, 50]
_STALE_AFTER_S = 3600


@dataclass
class _Run:
    start: float
    tokens: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    tool_calls: int = 0
    model_calls: int = 0
    model_errors: int = 0


class InvestigationMetricsPlugin(BasePlugin):
    """Records one data point per investigation (one runner invocation)."""

    def __init__(
        self, meter: metrics.Meter | None = None, name: str = "investigation_metrics"
    ) -> None:
        super().__init__(name=name)
        meter = meter or metrics.get_meter(METER_NAME)
        self._duration = meter.create_histogram(
            "k8s_investigator.investigation.duration",
            unit="s",
            description="Wall-clock time of one investigation",
            explicit_bucket_boundaries_advisory=_DURATION_BUCKETS,
        )
        self._tokens = meter.create_histogram(
            "k8s_investigator.investigation.tokens",
            unit="{token}",
            description="Total model tokens (input + output) used by one investigation",
            explicit_bucket_boundaries_advisory=_TOKEN_BUCKETS,
        )
        self._tool_calls = meter.create_histogram(
            "k8s_investigator.investigation.tool_calls",
            unit="{tool_call}",
            description="Tool calls made during one investigation",
            explicit_bucket_boundaries_advisory=_COUNT_BUCKETS,
        )
        self._model_calls = meter.create_histogram(
            "k8s_investigator.investigation.model_calls",
            unit="{call}",
            description="Model calls made during one investigation",
            explicit_bucket_boundaries_advisory=_COUNT_BUCKETS,
        )
        self._runs: dict[str, _Run] = {}

    def _run(self, invocation_id: str | None) -> _Run | None:
        return self._runs.get(invocation_id or "")

    async def before_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> None:
        now = time.monotonic()
        # A run that raised never reaches after_run_callback; drop stale ones.
        for key in [k for k, r in self._runs.items() if now - r.start > _STALE_AFTER_S]:
            del self._runs[key]
        self._runs[invocation_context.invocation_id] = _Run(start=now)
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> None:
        run = self._run(callback_context.invocation_id)
        if run is None:
            return None
        run.model_calls += 1
        usage = llm_response.usage_metadata
        if usage is not None:
            run.input_tokens += usage.prompt_token_count or 0
            run.output_tokens += (usage.candidates_token_count or 0) + (
                usage.thoughts_token_count or 0
            )
            run.tokens += usage.total_token_count or 0
        return None

    async def on_model_error_callback(
        self, *, callback_context: CallbackContext, **_: Any
    ):
        if run := self._run(callback_context.invocation_id):
            run.model_errors += 1
        return None

    async def before_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext
    ) -> None:
        # Counted even when a later check (tool policy) blocks the call: the
        # model asked for it, which is what the budget is about.
        if run := self._run(tool_context.invocation_id):
            run.tool_calls += 1
        return None

    async def after_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> None:
        run = self._runs.pop(invocation_context.invocation_id, None)
        if run is None:
            return None
        attrs = {
            "app": invocation_context.app_name,
            "outcome": "model_error" if run.model_errors else "completed",
        }
        self._duration.record(time.monotonic() - run.start, attributes=attrs)
        self._tokens.record(run.tokens, attributes=attrs)
        self._tool_calls.record(run.tool_calls, attributes=attrs)
        self._model_calls.record(run.model_calls, attributes=attrs)
        return None
