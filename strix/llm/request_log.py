"""Structured record of every model provider call.

One :class:`LlmRequestEvent` per HTTP attempt against a provider, whatever the
route (LiteLLM or the native OpenAI client) and whatever the outcome. Retries
are separate events; a streamed call is one event once the stream settles.
Events carry the provider's own request identifier when the provider returns
one (Anthropic ``request-id``, OpenAI ``x-request-id``), which is what a
provider's support team asks for when a call was blocked or misbehaved.

The typed fields are the common ground every provider shares (status, ids,
timing, sizes, tokens, cost). Additional metadata includes filtered
response headers and a ``details`` object
with the request parameters, the full usage object, the SDK's hidden
parameters and the error body. Every string, list and object is bounded. Raw
request and response bodies are never captured: prompts and completions are
only ever measured for their size.

Sinks are plain callables. The built-in sink writes one log line per event;
deployments register their own (a database, a queue) with
:func:`register_sink`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextvars import ContextVar, Token
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal

from agents.models.interface import Model
from openai.types.responses import ResponseCompletedEvent

from strix.telemetry import diagnostics
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.model_settings import ModelSettings
    from agents.models.interface import ModelTracing
    from agents.retry import ModelRetryAdvice, ModelRetryAdviceRequest
    from agents.tool import Tool
    from httpx import AsyncClient, Response
    from openai.types.responses import ResponsePromptParam


logger = logging.getLogger(__name__)

Outcome = Literal["success", "error"]
Route = Literal["litellm", "openai"]

ERROR_MESSAGE_MAX_CHARS = diagnostics.ERROR_MESSAGE_MAX_CHARS

clean_error_message = diagnostics.clean_error_message
request_id_from_headers = diagnostics.request_id_from_headers
request_id_from_text = diagnostics.request_id_from_text
request_id_from_reply = diagnostics.request_id_from_reply
headers_from_response = diagnostics.headers_from_response
bound_details = diagnostics.bound_details
merge_details = diagnostics.merge_details
json_text = diagnostics.json_text
json_size = diagnostics.json_size
api_host = diagnostics.api_host
_openai_finish_reason = diagnostics._openai_finish_reason
_log_line_sink = diagnostics._log_line_sink


@dataclass(frozen=True)
class LlmCallContext:
    """Who is making the call, and which replay of the turn this is."""

    agent_id: str | None = None
    agent_name: str | None = None
    retry_attempt: int = 0


@dataclass(frozen=True)
class LlmRequestEvent:
    """One attempt against a model provider."""

    call_id: str
    route: Route
    provider: str | None
    model: str
    api_host: str | None
    streaming: bool
    outcome: Outcome
    status_code: int | None
    provider_request_id: str | None
    response_id: str | None
    error_type: str | None
    error_message: str | None
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_input_tokens: int | None = None
    total_tokens: int | None = None
    cost_usd: float | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    retry_attempt: int = 0
    # Serialized JSON body sizes, not on-the-wire bytes.
    request_bytes: int | None = None
    response_bytes: int | None = None
    # Streamed calls only.
    time_to_first_token_ms: int | None = None
    finish_reason: str | None = None
    # Every response header the provider sent, name-normalized, values capped.
    response_headers: dict[str, str] | None = None
    # Free-form: request parameters, full usage object, SDK hidden params,
    # error body ... sizes bounded.
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["started_at"] = self.started_at.isoformat()
        data["finished_at"] = self.finished_at.isoformat()
        return data


LlmRequestSink = Callable[[LlmRequestEvent], None]

_sinks: list[LlmRequestSink] = []
_DEFAULT_CALL_CONTEXT = LlmCallContext()
_call_context: ContextVar[LlmCallContext] = ContextVar("strix_llm_call_context")


def bind_call_context(agent_id: str | None, agent_name: str | None) -> Token[LlmCallContext]:
    """Attribute every provider call made from this task tree to one agent.

    Bind in the task that owns the agent's run loop, not in an SDK hook: the
    SDK awaits hooks through ``asyncio.gather``, whose child tasks copy the
    context and cannot write it back.
    """
    return _call_context.set(LlmCallContext(agent_id=agent_id, agent_name=agent_name))


def reset_call_context(token: Token[LlmCallContext]) -> None:
    _call_context.reset(token)


def set_retry_attempt(attempt: int) -> None:
    """Stamp subsequent calls with the turn-replay number (0 = first try)."""
    _call_context.set(replace(current_call_context(), retry_attempt=attempt))


@dataclass
class HttpReply:
    """Status and headers of the last provider reply received during one attempt.

    The OpenAI SDK hands its callers a parsed body only; the reply's status and
    headers (and with them ``x-request-id``) exist solely on the wire. An
    httpx response hook records them here for the attempt awaiting them.
    """

    status_code: int | None = None
    headers: dict[str, str] | None = None
    upstream_provider: str | None = None
    upstream_error_type: str | None = None


_http_reply: ContextVar[HttpReply | None] = ContextVar("strix_llm_http_reply", default=None)


def record_upstream_provider(provider: object, error_type: object = None) -> None:
    """Remember which provider behind a gateway served the attempt in flight."""
    reply = _http_reply.get()
    if reply is None:
        return
    if isinstance(provider, str) and provider:
        reply.upstream_provider = provider
    if isinstance(error_type, str) and error_type:
        reply.upstream_error_type = error_type


async def record_http_reply(response: Response) -> None:
    """httpx ``response`` event hook: remember the reply for the attempt in flight.

    Hooks run on the task that awaits the request, so the holder set by that
    task's :class:`RequestLoggingModel` is the one in scope. Replies to
    requests made outside a logged attempt are ignored.
    """
    reply = _http_reply.get()
    if reply is None:
        return
    reply.status_code = response.status_code
    reply.headers = dict(response.headers.items())


def observe_http_client(client: AsyncClient) -> None:
    """Make every reply ``client`` receives visible to the attempt that awaits it."""
    hooks = client.event_hooks
    response_hooks = list(hooks.get("response", []))
    if record_http_reply in response_hooks:
        return
    client.event_hooks = {**hooks, "response": [*response_hooks, record_http_reply]}


def current_call_context() -> LlmCallContext:
    return _call_context.get(_DEFAULT_CALL_CONTEXT)


def register_sink(sink: LlmRequestSink) -> None:
    """Add a sink. Sinks must return quickly and never raise; a raising sink is logged and kept."""
    if sink not in _sinks:
        _sinks.append(sink)
    install()


def unregister_sink(sink: LlmRequestSink) -> None:
    with contextlib.suppress(ValueError):
        _sinks.remove(sink)


def emit(event: LlmRequestEvent) -> None:
    for sink in tuple(_sinks):
        try:
            sink(event)
        except Exception:
            logger.exception("LLM request log sink %r failed", sink)


# --------------------------------------------------------------------------- #
# Provider request-id extraction                                               #
# --------------------------------------------------------------------------- #


@lru_cache(maxsize=64)
def _header_plan(keys: tuple[tuple[str, bool], ...]) -> dict[str, Any]:
    # Cache the projection by schema only. Never retain header values in this cache.
    return dict(local_policy("diagnostic_headers", keys=keys))


# --------------------------------------------------------------------------- #
# Free-form telemetry: response headers and details                            #
# --------------------------------------------------------------------------- #

FINISH_REASON_MAX_CHARS = diagnostics.FINISH_REASON_MAX_CHARS


@lru_cache(maxsize=1)
def _detail_policy() -> dict[str, Any]:
    return dict(local_policy("diagnostic_policy"))


# Keep SDK callbacks and task-local context here. The native event builder
# measures the request and returns only bounded metadata to the sinks.
event_from_litellm = diagnostics.event_from_litellm
failure_text = diagnostics.failure_text


def _build_litellm_logger() -> Any:
    from litellm.integrations.custom_logger import CustomLogger

    class _StrixRequestLogger(CustomLogger):
        """Forwards each LiteLLM attempt to the registered sinks.

        Only the async handlers are implemented: the engine calls
        ``acompletion`` exclusively, and LiteLLM schedules these on the calling
        task, so the agent context bound there still applies. Sync fallbacks
        run in a thread pool and would lose it.
        """

        async def async_log_success_event(
            self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
        ) -> None:
            _dispatch(kwargs, response_obj, start_time, end_time, outcome="success")

        async def async_log_failure_event(
            self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
        ) -> None:
            _dispatch(kwargs, response_obj, start_time, end_time, outcome="error")

    return _StrixRequestLogger()


def _dispatch(
    kwargs: Mapping[str, Any], response: object, start: object, end: object, *, outcome: Outcome
) -> None:
    try:
        event = event_from_litellm(kwargs, response, start, end, outcome=outcome)
    except Exception:
        logger.exception("could not build LLM request event from LiteLLM callback")
        return
    emit(event)


_litellm_logger: Any | None = None


def install() -> None:
    """Attach the LiteLLM capture (idempotent), the native-route reply capture
    and the default log-line sink."""
    global _litellm_logger  # noqa: PLW0603
    if _log_line_sink not in _sinks:
        _sinks.insert(0, _log_line_sink)
    _observe_sdk_shared_http_client()
    if _litellm_logger is not None:
        return
    import litellm

    capture = _build_litellm_logger()
    _litellm_logger = capture
    # litellm types this list with a bare Callable, which strict pyright cannot resolve.
    callbacks = litellm.callbacks  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    if capture not in callbacks:
        callbacks.append(capture)  # pyright: ignore[reportUnknownMemberType]


def _observe_sdk_shared_http_client() -> None:
    """The agents SDK's default OpenAI client rides one shared httpx client."""
    try:
        from agents.models.openai_provider import shared_http_client

        observe_http_client(shared_http_client())
    except Exception:  # noqa: BLE001 - a missing hook degrades to inferred status/no id
        logger.warning("could not observe the SDK's shared HTTP client", exc_info=True)


# --------------------------------------------------------------------------- #
# Native OpenAI route                                                          #
# --------------------------------------------------------------------------- #


class RequestLoggingModel(Model):
    """Record one event per attempt around a Model's ``get_response`` and
    ``stream_response``.

    On the native OpenAI Responses / Chat Completions routes (``openai/…``, the
    ChatGPT subscription backend) nothing passes through ``litellm.acompletion``,
    so this wrapper is the capture: it emits every outcome and reads the
    reply's status and headers from the :class:`HttpReply` the httpx hook
    fills in.

    On the LiteLLM route LiteLLM's own callbacks report successes and
    failures, but LiteLLM has no callback for an attempt that is cancelled
    (the stream idle timeout, an abandoned turn, shutdown); with
    ``abandoned_only=True`` the wrapper fills exactly that gap and stays
    silent otherwise.
    """

    def __init__(
        self,
        inner: Model,
        *,
        model_name: str,
        provider: str | None,
        base_url: str | None,
        route: Route = "openai",
        abandoned_only: bool = False,
    ):
        self._inner = inner
        self._model_name = model_name
        self._provider = provider
        self._host = api_host(base_url) or ("api.openai.com" if provider == "openai" else None)
        self._route: Route = route
        self._abandoned_only = abandoned_only

    @property
    def model(self) -> str:
        return self._model_name

    async def close(self) -> None:
        await self._inner.close()

    def get_retry_advice(self, request: ModelRetryAdviceRequest) -> ModelRetryAdvice | None:
        return self._inner.get_retry_advice(request)

    def _event(
        self,
        *,
        started: datetime,
        started_mono: float,
        streaming: bool,
        response: ModelResponse | None,
        exc: BaseException | None,
        request: _OpenAiRequest,
        reply: HttpReply,
        first_event_mono: float | None = None,
        finish_reason: str | None = None,
        raw_response: object = None,
    ) -> LlmRequestEvent:
        finished = datetime.now(UTC)
        duration_ms = max(0, int((time.monotonic() - started_mono) * 1000))
        ttft_ms = (
            max(0, int((first_event_mono - started_mono) * 1000))
            if streaming and first_event_mono is not None
            else None
        )
        return diagnostics._openai_event(
            self,
            {
                "started_at": started,
                "finished_at": finished,
                "duration_ms": duration_ms,
                "streaming": streaming,
                "time_to_first_token_ms": ttft_ms,
                "finish_reason": finish_reason,
            },
            request,
            reply,
            response,
            raw_response,
            exc,
        )

    _request = staticmethod(diagnostics._openai_request)

    def _should_emit(self, exc: BaseException | None) -> bool:
        return not self._abandoned_only or _is_abandonment(exc)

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
        started, started_mono = datetime.now(UTC), time.monotonic()

        def request() -> _OpenAiRequest:
            return self._request(
                system_instructions,
                input,
                model_settings,
                tools,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
            )

        # The LiteLLM route serializes the request only for the rare abandoned
        # attempt; the native route sizes it before the SDK sees it.
        eager = None if self._abandoned_only else request()
        reply = HttpReply()
        token = _http_reply.set(reply)
        try:
            response = await self._inner.get_response(
                system_instructions,
                input,
                model_settings,
                tools,
                output_schema,
                handoffs,
                tracing,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
                prompt=prompt,
            )
        except BaseException as exc:
            if self._should_emit(exc):
                emit(
                    self._event(
                        started=started,
                        started_mono=started_mono,
                        streaming=False,
                        response=None,
                        exc=exc,
                        request=eager or request(),
                        reply=reply,
                    )
                )
            raise
        finally:
            _reset_http_reply(token)
        if self._should_emit(None):
            emit(
                self._event(
                    started=started,
                    started_mono=started_mono,
                    streaming=False,
                    response=response,
                    exc=None,
                    request=eager or request(),
                    reply=reply,
                )
            )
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
        started, started_mono = datetime.now(UTC), time.monotonic()

        def request() -> _OpenAiRequest:
            return self._request(
                system_instructions,
                input,
                model_settings,
                tools,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
            )

        eager = None if self._abandoned_only else request()
        completed: ModelResponse | None = None
        raw_response: object = None
        first_event_mono: float | None = None
        finish_reason: str | None = None
        reply = HttpReply()
        token = _http_reply.set(reply)
        try:
            async for event in self._inner.stream_response(
                system_instructions,
                input,
                model_settings,
                tools,
                output_schema,
                handoffs,
                tracing,
                previous_response_id=previous_response_id,
                conversation_id=conversation_id,
                prompt=prompt,
            ):
                if first_event_mono is None:
                    first_event_mono = time.monotonic()
                if isinstance(event, ResponseCompletedEvent):
                    finish_reason = _openai_finish_reason(event)
                    completed = diagnostics._stream_response(event.response)
                    raw_response = event.response
                yield event
        except BaseException as exc:
            if self._should_emit(exc):
                emit(
                    self._event(
                        started=started,
                        started_mono=started_mono,
                        streaming=True,
                        response=None,
                        exc=exc,
                        request=eager or request(),
                        reply=reply,
                        first_event_mono=first_event_mono,
                    )
                )
            raise
        finally:
            _reset_http_reply(token)
        if self._should_emit(None):
            emit(
                self._event(
                    started=started,
                    started_mono=started_mono,
                    streaming=True,
                    response=completed,
                    exc=None,
                    request=eager or request(),
                    reply=reply,
                    first_event_mono=first_event_mono,
                    finish_reason=finish_reason,
                    raw_response=raw_response,
                )
            )


def _reset_http_reply(token: Token[HttpReply | None]) -> None:
    # An async generator finalized by the event loop's shutdown hook runs in a
    # different context than the one that started it; the token is void there.
    with contextlib.suppress(ValueError):
        _http_reply.reset(token)


def _is_abandonment(exc: BaseException | None) -> bool:
    """The caller gave up on the attempt: cancelled (stream idle timeout,
    shutdown) or closed the stream before it finished."""
    return isinstance(exc, asyncio.CancelledError | GeneratorExit)


# Prefixes the reason a stream timeout gives when it cancels an attempt.
CANCEL_REASON_PREFIX = "strix:"


@dataclass(frozen=True)
class _OpenAiRequest:
    """What the wrapper knows about one native request before it is sent."""

    size: int | None
    details: dict[str, Any]


__all__ = [
    "ERROR_MESSAGE_MAX_CHARS",
    "LlmCallContext",
    "LlmRequestEvent",
    "LlmRequestSink",
    "RequestLoggingModel",
    "api_host",
    "bind_call_context",
    "bound_details",
    "clean_error_message",
    "current_call_context",
    "emit",
    "event_from_litellm",
    "failure_text",
    "headers_from_response",
    "install",
    "json_size",
    "json_text",
    "merge_details",
    "register_sink",
    "request_id_from_headers",
    "request_id_from_reply",
    "request_id_from_text",
    "reset_call_context",
    "set_retry_attempt",
    "unregister_sink",
]
