"""SDK model configuration helpers."""

from __future__ import annotations

import contextlib
import inspect
import logging
from collections.abc import AsyncGenerator
from typing import TYPE_CHECKING, Any, cast

from agents import (
    set_default_openai_api,  # noqa: F401 - SDK callback used by native route selection
)
from agents.model_settings import ModelSettings  # noqa: TC002 - native SDK settings
from agents.models.interface import Model, ModelProvider  # noqa: F401 - provider SDK exports
from agents.models.multi_provider import MultiProvider  # noqa: F401 - SDK provider base
from agents.models.openai_responses import OpenAIResponsesModel
from openai.types.responses import (
    ResponseCompletedEvent,
    ResponseOutputItemAddedEvent,
    ResponseOutputItemDoneEvent,
)

from strix import config
from strix.agents.prompt import CACHE_POINT
from strix.config import codex
from strix.config.loader import load_settings  # noqa: F401 - native provider settings
from strix.config.tool_call_arguments import repair_input
from strix.config.tool_call_ids import TurnCallIdRewriter, dedupe_input
from strix.config.tool_call_limits import TurnToolCallLimiter
from strix.llm import context_budget, request_log
from strix.llm.provider_errors import classify_provider_failure  # noqa: F401 - native quota policy
from strix.telemetry import diagnostics


_litellm_provider = diagnostics.litellm_provider
_register_litellm_cost_callback = diagnostics.register_cost_callback
routes_through_litellm = config.routes_through_litellm
bedrock_route_supports_prompt_caching = config.bedrock_route_supports_prompt_caching
APP_ATTRIBUTION_HEADERS = config.APP_ATTRIBUTION_HEADERS
OPENROUTER_ATTRIBUTION_HEADERS = config.OPENROUTER_ATTRIBUTION_HEADERS
attribution_headers = config.attribution_headers
resolve_api_type = config.resolve_api_type
resolve_effort_models = config.resolve_effort_models
model_supports_reasoning = config.model_supports_reasoning
model_supports_images = config.model_supports_images
is_known_openai_bare_model = config.is_known_openai_bare_model
_catalog_entry = config._catalog_entry
_catalog_supported_endpoints = config._catalog_supported_endpoints
_prompt_cache_name_candidates = config._prompt_cache_name_candidates
_bare_openai_name = config._bare_openai_name
_credentials_route = config._credentials_route
is_bedrock_route = config.is_bedrock_route
is_claude_model = config.is_claude_model
is_openrouter_model = config.is_openrouter_model
is_vercel_ai_gateway_model = config.is_vercel_ai_gateway_model
request_timeout_extra_args = config.request_timeout_extra_args

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.models.interface import ModelTracing
    from agents.retry import ModelRetryAdvice, ModelRetryAdviceRequest
    from agents.tool import Tool
    from openai import AsyncOpenAI
    from openai.types.responses.response_prompt_param import ResponsePromptParam

    from strix.config.settings import ReasoningEffort, Settings


logger = logging.getLogger(__name__)


provider_quota_pause = config.provider_quota_pause
_unless_out_of_quota = config.unless_out_of_quota
_retry_statusless_provider_errors = config.retry_statusless_provider_errors


class _CodexResponsesModel(OpenAIResponsesModel):
    """Responses model for the ChatGPT subscription backend (always streamed, stateless)."""

    def __init__(
        self,
        model: str,
        openai_client: AsyncOpenAI,
        *,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> None:
        super().__init__(model, openai_client)
        self._reasoning_effort = reasoning_effort

    def _codex_settings(self, model_settings: ModelSettings) -> ModelSettings:
        return config.subscription_settings(model_settings, self._reasoning_effort)

    async def _fetch_response(self, *args: Any, stream: bool = False, **kwargs: Any) -> Any:
        if len(args) >= 3:  # model_settings is positional arg 2
            args = (*args[:2], self._codex_settings(args[2]), *args[3:])
        try:
            events = await super()._fetch_response(*args, stream=True, **kwargs)  # type: ignore[call-overload]
        except Exception as exc:
            guardrail = self._as_guardrail(exc)
            if guardrail is not None:
                raise guardrail from exc
            raise
        guarded = self._guarded(events)
        if stream:
            return guarded
        final_response = None
        async for event in guarded:
            if getattr(event, "type", None) == "response.completed":
                final_response = event.response
        if final_response is None:
            msg = "ChatGPT backend stream ended without a completed response"
            raise RuntimeError(msg)
        return final_response

    def _as_guardrail(self, exc: BaseException) -> codex.CodexContentGuardrailError | None:
        if isinstance(exc, codex.CodexContentGuardrailError):
            return exc
        if codex.is_content_guardrail_error(exc):
            return codex.CodexContentGuardrailError(self.model, exc)
        return None

    async def _guarded(self, events: Any) -> AsyncIterator[Any]:
        """Convert mid-stream guardrail rejections and close the stream on exit."""
        try:
            async for event in events:
                yield event
        except Exception as exc:
            guardrail = self._as_guardrail(exc)
            if guardrail is not None:
                raise guardrail from exc
            raise
        finally:
            await self._aclose(events)

    @staticmethod
    async def _aclose(events: Any) -> None:
        aclose = getattr(events, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(Exception):
                await aclose()
            return
        close = getattr(events, "close", None)
        if callable(close):
            with contextlib.suppress(Exception):
                result = close()
                if inspect.isawaitable(result):
                    await result


_NonStreamingModel = request_log._NonStreamingModel


class _TurnGuardModel(Model):
    """Keep one turn from corrupting the conversation or running away.

    Tool-call ids: providers that number calls per turn (``exec_command:0``,
    ...) restart the counter each turn, so the same id eventually appears twice
    in one conversation and strict providers reject every subsequent request.
    Ids that collide with the history are rewritten before the turn is
    recorded, and already-corrupted histories are repaired on the way out.

    Tool-call arguments: a turn whose ``arguments`` are not valid JSON fails
    that one call with a parse error, but the raw string is recorded and
    strict providers then reject every request that replays it. Such
    arguments are rewritten to a valid JSON object on the way out (see
    :mod:`strix.config.tool_call_arguments`).

    Tool-call volume: a degenerate response can queue hundreds of calls that
    the run loop then honours one by one. Only the first
    ``LLM_MAX_TOOL_CALLS_PER_TURN`` calls of a response are kept.

    Stalled streams: a turn that emits a few tokens and then goes silent is
    not covered by the request timeout, which resets on any byte (keepalives
    included). ``LLM_STREAM_IDLE_TIMEOUT`` bounds the gap between events so the
    turn fails instead of hanging, and the existing retry path replays it.
    ``LLM_STREAM_FIRST_EVENT_TIMEOUT`` and ``LLM_STREAM_TOTAL_TIMEOUT`` bound
    the first event and the whole stream.
    """

    def __init__(
        self,
        inner: Model,
        *,
        max_tool_calls_per_turn: int = 0,
        stream_idle_timeout: float | None = None,
        first_event_timeout: float | None = None,
        total_timeout: float | None = None,
    ) -> None:
        self._inner = inner
        self._max_tool_calls_per_turn = max_tool_calls_per_turn
        self._stream_idle_timeout = stream_idle_timeout
        self._first_event_timeout = first_event_timeout
        self._total_timeout = total_timeout

    def _limiter(self) -> TurnToolCallLimiter:
        return TurnToolCallLimiter(self._max_tool_calls_per_turn)

    def _log_dropped(self, limiter: TurnToolCallLimiter) -> None:
        if limiter.dropped:
            logger.warning(
                "dropped %d tool call(s) past the per-response limit of %d",
                limiter.dropped,
                self._max_tool_calls_per_turn,
            )

    async def close(self) -> None:
        await self._inner.close()

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return self._inner.get_retry_advice(request)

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
    ) -> ModelResponse:
        sanitized = _sanitize_input(input)
        rewriter = TurnCallIdRewriter(sanitized)
        system_instructions, sanitized = _split_cached_prefix(
            system_instructions, sanitized, model_settings
        )
        response = await self._inner.get_response(
            system_instructions,
            cast("str | list[TResponseInputItem]", sanitized),
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        limiter = self._limiter()
        response.output = limiter.filter_items(rewriter.rewrite_items(list(response.output)))
        self._log_dropped(limiter)
        return response

    async def stream_response(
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
    ) -> AsyncIterator[TResponseStreamEvent]:
        sanitized = _sanitize_input(input)
        rewriter = TurnCallIdRewriter(sanitized)
        system_instructions, sanitized = _split_cached_prefix(
            system_instructions, sanitized, model_settings
        )
        limiter = self._limiter()
        stream = self._inner.stream_response(
            system_instructions,
            cast("str | list[TResponseInputItem]", sanitized),
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        async for event in _with_timeouts(
            stream,
            idle=self._stream_idle_timeout,
            first_event=self._first_event_timeout,
            total=self._total_timeout,
        ):
            guarded = _guard_event(event, rewriter, limiter)
            if guarded is not None:
                yield guarded
        self._log_dropped(limiter)


def _sanitize_input(model_input: str | list[TResponseInputItem]) -> str | list[Any]:
    return repair_input(dedupe_input(model_input))


def _split_cached_prefix(
    system_instructions: str | None,
    model_input: str | list[Any],
    model_settings: ModelSettings,
) -> tuple[str | None, str | list[Any]]:
    return context_budget.split_cached_prefix(
        system_instructions, model_input, model_settings, CACHE_POINT
    )


async def _aclose(stream: AsyncIterator[TResponseStreamEvent]) -> None:
    if isinstance(stream, AsyncGenerator):
        with contextlib.suppress(Exception):
            await stream.aclose()


async def _with_timeouts(
    stream: AsyncIterator[TResponseStreamEvent],
    *,
    idle: float | None = None,
    first_event: float | None = None,
    total: float | None = None,
) -> AsyncIterator[TResponseStreamEvent]:
    """Bound the first event, the gap between events and the whole stream; None is no bound."""
    iterator = stream.__aiter__()
    deadline = config.StreamDeadline(first_event, idle, total, request_log.CANCEL_REASON_PREFIX)
    while True:
        try:
            with deadline:
                event = await iterator.__anext__()
        except StopAsyncIteration:
            return
        except TimeoutError as exc:
            await _aclose(stream)
            logger.warning("%s; abandoning the turn", exc)
            raise
        yield event


def _guard_event(
    event: TResponseStreamEvent, rewriter: TurnCallIdRewriter, limiter: TurnToolCallLimiter
) -> TResponseStreamEvent | None:
    if isinstance(event, ResponseOutputItemAddedEvent | ResponseOutputItemDoneEvent):
        rewritten = rewriter.rewrite_item(event.item, event.output_index)
        if not limiter.allow(rewritten):
            return None
        if rewritten is not event.item:
            return event.model_copy(update={"item": rewritten})
        return event
    if isinstance(event, ResponseCompletedEvent):
        original = list(event.response.output)
        output = limiter.filter_items(rewriter.rewrite_items(original))
        if output != original:
            return event.model_copy(
                update={"response": event.response.model_copy(update={"output": output})}
            )
    return event


_completed_stream_event = diagnostics._completed_stream_event
_response_usage = diagnostics._response_usage


StrixProvider = config.StrixProvider
_CredentialedLitellmProvider = config._CredentialedLitellmProvider
_routes_via_litellm = config.routes_via_litellm
DEFAULT_MODEL_RETRY = config.default_model_retry()


configure_sdk_model_defaults = config.configure_sdk_model_defaults
configure_sdk_api_route = config.configure_sdk_api_route
_mirror_api_key_to_provider_env = config.mirror_api_key_to_provider_env


def provider_for_model(model_name: str, settings: Settings) -> StrixProvider:
    """Provider for a second model, which may need the other API from the main model's."""
    return StrixProvider(use_responses=resolve_api_type(model_name, settings) == "responses")


def _configure_litellm_compatibility() -> None:
    config.configure_litellm_compatibility(
        _register_litellm_cost_callback, _install_openrouter_stream_cost_capture
    )


# Agent ids are 8 hex characters and can repeat across runs; the session id
# OpenRouter pins a provider to must not, so each agent gets its own UUID.
_OPENROUTER_SESSION_IDS: dict[str, str] = {}


_install_openrouter_stream_cost_capture = diagnostics.install_openrouter_stream_cost_capture


_configure_attribution = config.configure_attribution
_configure_extra_headers = config.configure_extra_headers
_merge_litellm_headers = config.merge_litellm_headers
_register_openai_client_with_headers = config.register_openai_client_with_headers


uses_chat_completions_tool_schema = config.uses_chat_completions_tool_schema
supports_strict_tool_schemas = config.supports_strict_tool_schemas
_is_azure_route = config._is_azure_route
