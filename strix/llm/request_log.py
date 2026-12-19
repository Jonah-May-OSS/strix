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

import logging
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents.models.interface import Model
from openai.types.responses import ResponseCompletedEvent

from strix.telemetry import diagnostics
from strix.utils.local_policy import (
    local_policy,  # noqa: F401 - used by native diagnostic policy callbacks
)


if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents.agent_output import AgentOutputSchemaBase
    from agents.handoffs import Handoff
    from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
    from agents.model_settings import ModelSettings
    from agents.models.interface import ModelTracing
    from agents.retry import ModelRetryAdvice, ModelRetryAdviceRequest
    from agents.tool import Tool
    from httpx import Response
    from openai.types.responses import ResponsePromptParam


logger = logging.getLogger(__name__)

diagnostics._init_request_records()
Outcome = diagnostics.Outcome
Route = diagnostics.Route
LlmCallContext = diagnostics.LlmCallContext
LlmRequestEvent = diagnostics.LlmRequestEvent
LlmRequestSink = diagnostics.LlmRequestSink
HttpReply = diagnostics.HttpReply
_OpenAiRequest = diagnostics._OpenAiRequest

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


_DEFAULT_CALL_CONTEXT = LlmCallContext()
bind_call_context = diagnostics.bind_call_context
reset_call_context = diagnostics.reset_call_context
current_call_context = diagnostics.current_call_context
set_retry_attempt = diagnostics.set_retry_attempt


_http_reply = diagnostics._http_reply
record_upstream_provider = diagnostics.record_upstream_provider
observe_http_client = diagnostics.observe_http_client
register_sink = diagnostics.register_sink
unregister_sink = diagnostics.unregister_sink
emit = diagnostics.emit
install = diagnostics.install
_dispatch = diagnostics._dispatch


async def record_http_reply(response: Response) -> None:
    """httpx ``response`` event hook: remember the reply for the attempt in flight.

    Hooks run on the task that awaits the request, so the holder set by that
    task's :class:`RequestLoggingModel` is the one in scope. Replies to
    requests made outside a logged attempt are ignored.
    """
    diagnostics._record_http_reply(response)


_header_plan = diagnostics._header_plan
_detail_policy = diagnostics._detail_policy
_reset_http_reply = diagnostics._reset_http_reply
_is_abandonment = diagnostics._is_abandonment
FINISH_REASON_MAX_CHARS = diagnostics.FINISH_REASON_MAX_CHARS


# The native builder measures the request and returns bounded metadata.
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
        return diagnostics._openai_event(
            self,
            diagnostics._request_timing(
                started, started_mono, streaming, first_event_mono, finish_reason
            ),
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


# Prefixes the reason a stream timeout gives when it cancels an attempt.
CANCEL_REASON_PREFIX = "strix:"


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
