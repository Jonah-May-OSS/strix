from collections.abc import AsyncIterator
from typing import Any

from agents.agent_output import AgentOutputSchemaBase
from agents.handoffs import Handoff
from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
from agents.model_settings import ModelSettings
from agents.models.interface import Model, ModelTracing
from agents.retry import ModelRetryAdvice, ModelRetryAdviceRequest
from agents.tool import Tool
from openai.types.responses.response_prompt_param import ResponsePromptParam

from strix.config.tool_call_ids import TurnCallIdRewriter

def sanitize_input(model_input: str | list[TResponseInputItem]) -> str | list[Any]: ...
def split_model_prefix(
    system_instructions: str | None, model_input: str | list[Any], model_settings: ModelSettings
) -> tuple[str | None, str | list[Any]]: ...

class ResponseGuard:
    def finish(self, response: ModelResponse) -> ModelResponse: ...
    def event(self, event: TResponseStreamEvent) -> TResponseStreamEvent | None: ...
    def timed(
        self, stream: AsyncIterator[TResponseStreamEvent]
    ) -> AsyncIterator[TResponseStreamEvent]: ...
    def complete(self) -> None: ...

class ResponseLimits:
    async def close(self) -> None: ...
    def _prepare_response(self, *args: Any, stream: bool) -> tuple[ResponseGuard, Any]: ...
    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse: ...
    def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]: ...
    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None: ...
    def _guard_history(
        self,
        system_instructions: str | None,
        model_input: str | list[TResponseInputItem],
        model_settings: ModelSettings,
    ) -> tuple[str | None, str | list[Any], ResponseGuard]: ...
    _inner: Model
    _max_tool_calls_per_turn: int
    _stream_idle_timeout: float | None
    _first_event_timeout: float | None
    _total_timeout: float | None
    def __init__(
        self,
        inner: Model,
        *,
        max_tool_calls_per_turn: int = ...,
        stream_idle_timeout: float | None = ...,
        first_event_timeout: float | None = ...,
        total_timeout: float | None = ...,
    ) -> None: ...
    def _limiter(self) -> TurnToolCallLimiter: ...
    def _log_dropped(self, limiter: TurnToolCallLimiter) -> None: ...

def guard_event(
    event: TResponseStreamEvent, rewriter: TurnCallIdRewriter, limiter: TurnToolCallLimiter
) -> TResponseStreamEvent | None: ...

class TurnToolCallLimiter:
    def __init__(self, limit: int) -> None: ...
    @property
    def dropped(self) -> int: ...
    @property
    def enabled(self) -> bool: ...
    def allow(self, item: Any) -> bool: ...
    def filter_items(self, items: list[Any]) -> list[Any]: ...
