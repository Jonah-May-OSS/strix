from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, ClassVar, cast

import httpx
import pytest
from agents.items import ModelResponse
from agents.models import _openai_shared
from agents.models.fake_id import FAKE_RESPONSES_ID
from agents.models.interface import Model
from agents.models.openai_provider import shared_http_client
from agents.tool import FunctionTool
from agents.usage import Usage
from litellm.llms.anthropic.common_utils import AnthropicError
from openai import APIStatusError, APITimeoutError, PermissionDeniedError
from openai.types.responses import Response, ResponseCompletedEvent, ResponseCreatedEvent
from openai.types.responses.response import IncompleteDetails

from strix.config import codex, models
from strix.llm import request_log


if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, AsyncIterator, Iterator

    from strix.llm.request_log import LlmRequestEvent


ANTHROPIC_BLOCK_BODY = (
    '{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by '
    'content filtering policy"},"request_id":"req_011CVBodyOnly00"}'
)


@pytest.fixture
def captured() -> Iterator[list[LlmRequestEvent]]:
    events: list[LlmRequestEvent] = []
    request_log.register_sink(events.append)
    try:
        yield events
    finally:
        request_log.unregister_sink(events.append)


@pytest.fixture(autouse=True)
def _reset_context() -> Iterator[None]:
    token = request_log.bind_call_context(None, None)
    try:
        yield
    finally:
        request_log.reset_call_context(token)


def _anthropic_kwargs(
    exc: BaseException | None,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    slo: dict[str, Any] = {
        "model": "claude-sonnet-4-5",
        "custom_llm_provider": "anthropic",
        "api_base": "https://api.anthropic.com",
        "stream": False,
        "litellm_call_id": "call-1",
        "hidden_params": {
            "additional_headers": {f"llm_provider-{k}": v for k, v in (headers or {}).items()},
            "response_cost": 0.0123,
        },
    }
    if exc is not None:
        slo["error_information"] = {
            "error_code": str(getattr(exc, "status_code", "")),
            "error_class": type(exc).__name__,
            "llm_provider": "anthropic",
            "error_message": str(exc),
        }
    kwargs: dict[str, Any] = {
        "model": "anthropic/claude-sonnet-4-5",
        "custom_llm_provider": "anthropic",
        "litellm_call_id": "call-1",
        "stream": False,
        "standard_logging_object": slo,
        "litellm_params": {"api_base": "https://api.anthropic.com", "api_key": "sk-ant-secret"},
        "messages": [{"role": "user", "content": "SECRET PROMPT"}],
    }
    if exc is not None:
        kwargs["exception"] = exc
    return kwargs


@dataclass
class _FakeUsage:
    prompt_tokens: int = 120
    completion_tokens: int = 30
    total_tokens: int = 150
    prompt_tokens_details: None = None
    cache_read_input_tokens: int = 100


class _FakeResponse:
    id = "msg_01abc"
    usage = _FakeUsage()
    _hidden_params: ClassVar[dict[str, Any]] = {}
    choices: ClassVar[list[Any]] = [{"message": {"content": "SECRET COMPLETION"}}]


def _anthropic_error(
    status: int, body: str, headers: dict[str, str] | None = None
) -> AnthropicError:
    return AnthropicError(status, body, headers=httpx.Headers(headers or {}))


# --------------------------------------------------------------------------- #
# request-id extraction                                                        #
# --------------------------------------------------------------------------- #


def test_diagnostic_plan_never_receives_header_values(monkeypatch: pytest.MonkeyPatch) -> None:
    request_log._header_plan.cache_clear()
    original = request_log.local_policy
    calls = []

    def capture(operation: str, **fields: Any) -> Any:
        calls.append(fields)
        return original(operation, **fields)

    monkeypatch.setattr(request_log, "local_policy", capture)
    for value in ["first-private-id", "second-private-id"]:
        headers = {"Request-Id": value, "set-cookie": "private-cookie"}
        assert request_log.request_id_from_headers(headers) == value
        assert request_log.headers_from_response(headers) == {
            "request-id": value,
        }
    assert calls == [{"keys": (("Request-Id", True), ("set-cookie", True))}]


# --------------------------------------------------------------------------- #
# LiteLLM route                                                                #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_call_context_is_isolated_between_tasks() -> None:
    seen: dict[str, str | None] = {}

    async def run(agent_id: str) -> None:
        token = request_log.bind_call_context(agent_id, None)
        try:
            await asyncio.sleep(0)
            seen[agent_id] = request_log.current_call_context().agent_id
        finally:
            request_log.reset_call_context(token)

    await asyncio.gather(run("a"), run("b"))
    assert seen == {"a": "a", "b": "b"}
    assert request_log.current_call_context().agent_id is None


@pytest.mark.asyncio
async def test_litellm_logger_dispatches_and_isolates_sink_failures(
    captured: list[LlmRequestEvent], caplog: pytest.LogCaptureFixture
) -> None:
    def boom(_event: LlmRequestEvent) -> None:
        raise RuntimeError("sink down")

    request_log.register_sink(boom)
    try:
        logger = request_log._build_litellm_logger()
        with caplog.at_level(logging.ERROR, logger="strix.llm.request_log"):
            await logger.async_log_success_event(
                _anthropic_kwargs(None, headers={"request-id": "req_dispatch"}),
                _FakeResponse(),
                None,
                None,
            )
            await logger.async_log_failure_event(
                _anthropic_kwargs(_anthropic_error(400, ANTHROPIC_BLOCK_BODY)), None, None, None
            )
    finally:
        request_log.unregister_sink(boom)

    assert [e.outcome for e in captured] == ["success", "error"]
    assert captured[0].provider_request_id == "req_dispatch"
    assert captured[1].provider_request_id == "req_011CVBodyOnly00"
    assert sum("sink down" in r.getMessage() or "failed" in r.getMessage() for r in caplog.records)


def test_log_line_sink_formats_without_content(caplog: pytest.LogCaptureFixture) -> None:
    exc = _anthropic_error(400, ANTHROPIC_BLOCK_BODY, {"request-id": "req_line01"})
    event = request_log.event_from_litellm(
        _anthropic_kwargs(exc, headers={"request-id": "req_line01"}),
        None,
        None,
        None,
        outcome="error",
    )
    with caplog.at_level(logging.DEBUG, logger="strix.llm.request_log"):
        request_log._log_line_sink(event)
    line = caplog.records[-1].getMessage()
    assert "request_id=req_line01" in line
    assert "status=400" in line
    assert "provider=anthropic" in line
    assert "upstream=- upstream_error=-" in line
    assert "SECRET PROMPT" not in line


def test_log_line_names_upstream_recorded_during_attempt(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exc = _anthropic_error(400, ANTHROPIC_BLOCK_BODY, {})
    token = request_log._http_reply.set(request_log.HttpReply())
    try:
        request_log.record_upstream_provider("Together", "provider_unavailable")
        event = request_log.event_from_litellm(
            _anthropic_kwargs(exc), None, None, None, outcome="error"
        )
    finally:
        request_log._http_reply.reset(token)
    assert event.details is not None
    assert event.details["upstream_provider"] == "Together"
    with caplog.at_level(logging.DEBUG, logger="strix.llm.request_log"):
        request_log._log_line_sink(event)
    line = caplog.records[-1].getMessage()
    assert "upstream=Together upstream_error=provider_unavailable" in line


# --------------------------------------------------------------------------- #
# sizes, timing, finish reason, free-form headers and details                  #
# --------------------------------------------------------------------------- #


def test_detail_plan_keeps_private_values_and_keys_in_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = request_log.local_policy
    calls = []

    def capture(operation: str, **fields: Any) -> Any:
        calls.append(fields)
        return original(operation, **fields)

    monkeypatch.setattr(request_log, "local_policy", capture)
    assert request_log.bound_details(
        {
            "private-name": [
                None,
                {"access_token": "private-token", "api_key\x1f": "private-key", "input_tokens": 3},
                "private-text",
            ],
            "_dropped": ["fake"],
        }
    ) == {"private-name": [None, {"input_tokens": 3}, "private-text"]}
    assert calls and "private" not in repr(calls)

    def unavailable(*_args: Any, **_kwargs: Any) -> None:
        raise OSError

    monkeypatch.setattr(request_log, "local_policy", unavailable)
    assert request_log.bound_details({"note": "private-text"}) is None


# --------------------------------------------------------------------------- #
# Native OpenAI route                                                          #
# --------------------------------------------------------------------------- #


def _openai_response(response_id: str, *, usage: Usage | None = None) -> ModelResponse:
    return ModelResponse(
        output=[],
        usage=usage or Usage(requests=1, input_tokens=10, output_tokens=5, total_tokens=15),
        response_id=response_id,
    )


def _completed_event(response_id: str) -> ResponseCompletedEvent:
    response = Response(
        id=response_id,
        created_at=0,
        model="gpt-5",
        object="response",
        output=[],
        parallel_tool_calls=False,
        tool_choice="auto",
        tools=[],
    )
    return ResponseCompletedEvent(response=response, sequence_number=1, type="response.completed")


class _Inner(Model):
    def __init__(
        self,
        *,
        response: ModelResponse | None = None,
        exc: BaseException | None = None,
        stream_events: list[Any] | None = None,
        fail_after: int | None = None,
    ) -> None:
        self._response = response
        self._exc = exc
        self._stream_events = stream_events or []
        self._fail_after = fail_after
        self.closed = False

    async def get_response(self, *_args: Any, **_kwargs: Any) -> ModelResponse:
        if self._exc is not None:
            raise self._exc
        assert self._response is not None
        return self._response

    async def stream_response(self, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        for index, event in enumerate(self._stream_events):
            if self._fail_after is not None and index == self._fail_after:
                assert self._exc is not None
                raise self._exc
            yield event

    async def close(self) -> None:
        self.closed = True


_CALL_ARGS: tuple[Any, ...] = (None, "hi", None, [], None, [], None)
_CALL_KWARGS: dict[str, Any] = {
    "previous_response_id": None,
    "conversation_id": None,
    "prompt": None,
}


def _openai_status_error(status: int, request_id: str | None, body: str = "") -> APIStatusError:
    request = httpx.Request("POST", "https://api.openai.com/v1/responses")
    headers = {"x-request-id": request_id} if request_id else {}
    response = httpx.Response(status, request=request, headers=headers, text=body)
    if status == 403:
        return PermissionDeniedError(body or "denied", response=response, body=None)
    return APIStatusError(body or f"status {status}", response=response, body=None)


@pytest.mark.asyncio
async def test_openai_route_success_event(captured: list[LlmRequestEvent]) -> None:
    model = request_log.RequestLoggingModel(
        _Inner(response=_openai_response("resp_123")),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    result = await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    assert result.response_id == "resp_123"
    assert len(captured) == 1
    event = captured[0]
    assert event.route == "openai"
    assert event.provider == "openai"
    assert event.api_host == "api.openai.com"
    assert event.outcome == "success"
    assert event.status_code == 200
    assert event.response_id == "resp_123"
    assert event.provider_request_id is None
    assert (event.input_tokens, event.output_tokens, event.total_tokens) == (10, 5, 15)
    assert event.streaming is False
    assert model.model == "gpt-5"


@pytest.mark.asyncio
async def test_openai_route_drops_the_sdk_placeholder_response_id(
    captured: list[LlmRequestEvent],
) -> None:
    """Chat-completions backends get ``__fake_id__`` from the SDK, not a provider id."""
    model = request_log.RequestLoggingModel(
        _Inner(response=_openai_response(FAKE_RESPONSES_ID)),
        model_name="anthropic/claude-sonnet-4-5",
        provider="openai",
        base_url="https://openrouter.ai/api/v1",
    )
    await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    assert len(captured) == 1
    assert captured[0].response_id is None
    assert FAKE_RESPONSES_ID not in str(captured[0].to_dict())


@pytest.mark.asyncio
async def test_openai_route_streaming_drops_the_sdk_placeholder_response_id(
    captured: list[LlmRequestEvent],
) -> None:
    model = request_log.RequestLoggingModel(
        _Inner(stream_events=[_completed_event(FAKE_RESPONSES_ID)]),
        model_name="anthropic/claude-sonnet-4-5",
        provider="openai",
        base_url="https://openrouter.ai/api/v1",
    )
    async for _ in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
        pass

    assert len(captured) == 1
    assert captured[0].response_id is None
    assert FAKE_RESPONSES_ID not in str(captured[0].to_dict())


@pytest.mark.asyncio
async def test_openai_route_blocked_request_keeps_header_request_id(
    captured: list[LlmRequestEvent],
) -> None:
    exc = _openai_status_error(403, "req_openai_blocked", "content policy violation")
    model = request_log.RequestLoggingModel(
        _Inner(exc=exc),
        model_name="gpt-5",
        provider="openai",
        base_url="https://gateway.corp.example/v1?token=abc",
    )
    with pytest.raises(PermissionDeniedError):
        await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    event = captured[0]
    assert event.outcome == "error"
    assert event.status_code == 403
    assert event.provider_request_id == "req_openai_blocked"
    assert event.error_type == "PermissionDeniedError"
    assert event.api_host == "gateway.corp.example"
    assert "token=abc" not in str(event.to_dict())


@pytest.mark.asyncio
async def test_openai_route_timeout_event(captured: list[LlmRequestEvent]) -> None:
    exc = APITimeoutError(httpx.Request("POST", "https://api.openai.com/v1/responses"))
    model = request_log.RequestLoggingModel(
        _Inner(exc=exc), model_name="gpt-5", provider="openai", base_url=None
    )
    with pytest.raises(APITimeoutError):
        await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)
    assert captured[0].outcome == "error"
    assert captured[0].status_code is None
    assert captured[0].error_type == "APITimeoutError"
    assert captured[0].provider_request_id is None


@pytest.mark.asyncio
async def test_openai_route_cancellation_is_logged_as_an_abandoned_attempt(
    captured: list[LlmRequestEvent],
) -> None:
    model = request_log.RequestLoggingModel(
        _Inner(exc=asyncio.CancelledError()), model_name="gpt-5", provider="openai", base_url=None
    )
    with pytest.raises(asyncio.CancelledError):
        await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    assert len(captured) == 1
    event = captured[0]
    assert event.outcome == "error"
    assert event.error_type == "CancelledError"
    assert event.status_code is None
    assert "cancelled" in (event.error_message or "")
    assert event.request_bytes is not None


class _ReplyingInner(_Inner):
    """Behaves like the OpenAI SDK: the wire reply is only visible to the httpx hook."""

    def __init__(self, *, reply: httpx.Response, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._reply = reply

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:
        await request_log.record_http_reply(self._reply)
        return await super().get_response(*args, **kwargs)

    async def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
        await request_log.record_http_reply(self._reply)
        async for event in super().stream_response(*args, **kwargs):
            yield event


def _wire_reply(status: int, headers: dict[str, str]) -> httpx.Response:
    return httpx.Response(
        status,
        request=httpx.Request("POST", "https://api.openai.com/v1/responses"),
        headers=headers,
    )


@pytest.mark.asyncio
async def test_openai_route_success_reads_request_id_and_headers_from_the_wire(
    captured: list[LlmRequestEvent],
) -> None:
    reply = _wire_reply(
        200,
        {
            "x-request-id": "req_wire_ok",
            "openai-processing-ms": "812",
            "x-ratelimit-remaining-tokens": "999",
            "Set-Cookie": "__cf_bm=abc",
        },
    )
    model = request_log.RequestLoggingModel(
        _ReplyingInner(reply=reply, response=_openai_response("resp_wire")),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    event = captured[0]
    assert event.outcome == "success"
    assert event.status_code == 200
    assert event.provider_request_id == "req_wire_ok"
    assert event.response_id == "resp_wire"
    assert event.response_headers is not None
    assert event.response_headers["openai-processing-ms"] == "812"
    assert event.response_headers["x-ratelimit-remaining-tokens"] == "999"
    assert "set-cookie" not in event.response_headers


@pytest.mark.asyncio
async def test_openai_route_streaming_success_reads_request_id_from_the_wire(
    captured: list[LlmRequestEvent],
) -> None:
    reply = _wire_reply(200, {"x-request-id": "req_wire_stream"})
    model = request_log.RequestLoggingModel(
        _ReplyingInner(reply=reply, stream_events=[_completed_event("resp_s")]),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    _ = [e async for e in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS)]

    assert captured[0].provider_request_id == "req_wire_stream"
    assert captured[0].response_id == "resp_s"
    assert captured[0].response_headers == {"x-request-id": "req_wire_stream"}


@pytest.mark.asyncio
async def test_openai_route_cancel_midstream_keeps_the_wire_status_and_request_id(
    captured: list[LlmRequestEvent],
) -> None:
    reply = _wire_reply(200, {"x-request-id": "req_wire_cancel"})
    created = ResponseCreatedEvent(
        response=_completed_event("resp_c").response, sequence_number=0, type="response.created"
    )
    model = request_log.RequestLoggingModel(
        _ReplyingInner(
            reply=reply,
            stream_events=[created, created],
            exc=asyncio.CancelledError(),
            fail_after=1,
        ),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    with pytest.raises(asyncio.CancelledError):
        async for _ in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
            pass

    event = captured[0]
    assert event.outcome == "error"
    assert event.error_type == "CancelledError"
    assert event.status_code == 200
    assert event.provider_request_id == "req_wire_cancel"
    assert event.streaming is True
    assert event.time_to_first_token_ms is not None


@pytest.mark.asyncio
async def test_openai_route_error_prefers_exception_fields_over_the_wire_reply(
    captured: list[LlmRequestEvent],
) -> None:
    exc = _openai_status_error(429, "req_exc")
    model = request_log.RequestLoggingModel(
        _ReplyingInner(reply=_wire_reply(200, {"x-request-id": "req_stale"}), exc=exc),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    with pytest.raises(APIStatusError):
        await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)
    assert captured[0].status_code == 429
    assert captured[0].provider_request_id == "req_exc"


@pytest.mark.asyncio
async def test_http_reply_hook_ignores_requests_outside_an_attempt() -> None:
    await request_log.record_http_reply(_wire_reply(500, {"x-request-id": "req_nobody"}))
    assert request_log._http_reply.get() is None


@pytest.mark.asyncio
async def test_http_reply_is_scoped_to_the_attempt_that_awaits_it(
    captured: list[LlmRequestEvent],
) -> None:
    def _model(request_id: str, response_id: str) -> request_log.RequestLoggingModel:
        return request_log.RequestLoggingModel(
            _ReplyingInner(
                reply=_wire_reply(200, {"x-request-id": request_id}),
                response=_openai_response(response_id),
            ),
            model_name="gpt-5",
            provider="openai",
            base_url=None,
        )

    await asyncio.gather(
        _model("req_a", "resp_a").get_response(*_CALL_ARGS, **_CALL_KWARGS),
        _model("req_b", "resp_b").get_response(*_CALL_ARGS, **_CALL_KWARGS),
    )
    by_response = {e.response_id: e.provider_request_id for e in captured}
    assert by_response == {"resp_a": "req_a", "resp_b": "req_b"}
    assert request_log._http_reply.get() is None


@pytest.mark.asyncio
async def test_litellm_route_wrapper_only_logs_abandoned_attempts(
    captured: list[LlmRequestEvent],
) -> None:
    ok = request_log.RequestLoggingModel(
        _Inner(response=_openai_response("resp_ok")),
        model_name="anthropic/claude-sonnet-4-5",
        provider="anthropic",
        base_url=None,
        route="litellm",
        abandoned_only=True,
    )
    await ok.get_response(*_CALL_ARGS, **_CALL_KWARGS)
    failed = request_log.RequestLoggingModel(
        _Inner(exc=_openai_status_error(500, "req_litellm_handles_this")),
        model_name="anthropic/claude-sonnet-4-5",
        provider="anthropic",
        base_url=None,
        route="litellm",
        abandoned_only=True,
    )
    with pytest.raises(APIStatusError):
        await failed.get_response(*_CALL_ARGS, **_CALL_KWARGS)
    assert captured == []

    cancelled = request_log.RequestLoggingModel(
        _Inner(stream_events=[_completed_event("r")], exc=asyncio.CancelledError(), fail_after=0),
        model_name="anthropic/claude-sonnet-4-5",
        provider="anthropic",
        base_url="https://api.anthropic.com",
        route="litellm",
        abandoned_only=True,
    )
    with pytest.raises(asyncio.CancelledError):
        async for _ in cancelled.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
            pass

    assert len(captured) == 1
    event = captured[0]
    assert event.route == "litellm"
    assert event.provider == "anthropic"
    assert event.api_host == "api.anthropic.com"
    assert event.outcome == "error"
    assert event.error_type == "CancelledError"
    assert event.streaming is True
    assert event.request_bytes is not None


@pytest.mark.asyncio
async def test_stream_closed_early_is_logged_as_abandoned(captured: list[LlmRequestEvent]) -> None:
    created = ResponseCreatedEvent(
        response=_completed_event("resp_e").response, sequence_number=0, type="response.created"
    )
    model = request_log.RequestLoggingModel(
        _Inner(stream_events=[created, created, created]),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    stream = cast("AsyncGenerator[Any, None]", model.stream_response(*_CALL_ARGS, **_CALL_KWARGS))
    await stream.__anext__()
    await stream.aclose()

    assert len(captured) == 1
    assert captured[0].error_type == "GeneratorExit"
    assert "closed by the caller" in (captured[0].error_message or "")


@pytest.mark.asyncio
async def test_openai_route_streaming_success(captured: list[LlmRequestEvent]) -> None:
    created = ResponseCreatedEvent(
        response=_completed_event("resp_stream").response,
        sequence_number=0,
        type="response.created",
    )
    model = request_log.RequestLoggingModel(
        _Inner(stream_events=[created, _completed_event("resp_stream")]),
        model_name="gpt-5",
        provider="openai-codex",
        base_url="https://chatgpt.com/backend-api",
    )
    events = [e async for e in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS)]

    assert len(events) == 2
    assert len(captured) == 1
    event = captured[0]
    assert event.streaming is True
    assert event.outcome == "success"
    assert event.response_id == "resp_stream"
    assert event.provider == "openai-codex"
    assert event.api_host == "chatgpt.com"


@pytest.mark.asyncio
async def test_openai_route_streaming_failure_midstream(captured: list[LlmRequestEvent]) -> None:
    exc = _openai_status_error(500, "req_mid_stream", "upstream reset")
    created = ResponseCreatedEvent(
        response=_completed_event("resp_x").response, sequence_number=0, type="response.created"
    )
    model = request_log.RequestLoggingModel(
        _Inner(stream_events=[created, created], exc=exc, fail_after=1),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    received = 0
    with pytest.raises(APIStatusError):
        async for _ in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
            received += 1

    assert received == 1
    assert len(captured) == 1
    assert captured[0].streaming is True
    assert captured[0].outcome == "error"
    assert captured[0].status_code == 500
    assert captured[0].provider_request_id == "req_mid_stream"
    assert captured[0].time_to_first_token_ms is not None
    assert captured[0].response_bytes == len(b"upstream reset")


@pytest.mark.asyncio
async def test_openai_route_success_carries_request_and_response_sizes(
    captured: list[LlmRequestEvent],
) -> None:
    tool = FunctionTool(
        name="lookup",
        description="Look something up",
        params_json_schema={"type": "object", "properties": {"q": {"type": "string"}}},
        on_invoke_tool=_noop_tool,
    )
    model = request_log.RequestLoggingModel(
        _Inner(response=_openai_response("resp_sized")),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    args = list(_CALL_ARGS)
    args[0] = "SYSTEM SECRET INSTRUCTIONS"
    args[3] = [tool]
    await model.get_response(*args, **_CALL_KWARGS)

    event = captured[0]
    expected = request_log.json_size(
        {
            "instructions": "SYSTEM SECRET INSTRUCTIONS",
            "input": "hi",
            "tools": [
                {
                    "name": "lookup",
                    "description": "Look something up",
                    "parameters": tool.params_json_schema,
                }
            ],
        }
    )
    assert event.request_bytes == expected
    assert event.response_bytes == request_log.json_size([])
    assert event.time_to_first_token_ms is None
    assert event.finish_reason is None
    assert event.response_headers is None
    assert event.details is not None
    assert event.details["request"]["tool_count"] == 1
    assert event.details["request"]["input_items"] == 1
    assert event.details["response"]["usage"]["input_tokens"] == 10
    assert "SYSTEM SECRET INSTRUCTIONS" not in str(event.to_dict())


@pytest.mark.asyncio
async def test_openai_route_error_carries_response_headers_and_body_size(
    captured: list[LlmRequestEvent],
) -> None:
    request = httpx.Request("POST", "https://api.openai.com/v1/responses")
    body = '{"error":{"message":"Rate limit reached","type":"tokens"}}'
    response = httpx.Response(
        429,
        request=request,
        headers={
            "x-request-id": "req_429_openai",
            "x-ratelimit-limit-tokens": "30000",
            "x-ratelimit-remaining-tokens": "0",
            "x-ratelimit-reset-tokens": "6ms",
            "retry-after": "1",
            "openai-organization": "org-secret",
        },
        text=body,
    )
    exc = APIStatusError("rate limited", response=response, body=None)
    model = request_log.RequestLoggingModel(
        _Inner(exc=exc), model_name="gpt-5", provider="openai", base_url=None
    )
    with pytest.raises(APIStatusError):
        await model.get_response(*_CALL_ARGS, **_CALL_KWARGS)

    event = captured[0]
    assert event.status_code == 429
    assert event.provider_request_id == "req_429_openai"
    assert event.response_headers == {
        "x-request-id": "req_429_openai",
        "x-ratelimit-limit-tokens": "30000",
        "x-ratelimit-remaining-tokens": "0",
        "x-ratelimit-reset-tokens": "6ms",
        "retry-after": "1",
        "openai-organization": "org-secret",
        "content-length": str(len(body.encode())),
        "content-type": "text/plain; charset=utf-8",
    }
    assert event.response_bytes is not None and event.response_bytes > 0
    assert event.details is not None
    assert event.details["request"]["tool_count"] == 0


@pytest.mark.asyncio
async def test_openai_route_streaming_ttft_and_finish_reason(
    captured: list[LlmRequestEvent],
) -> None:
    created = ResponseCreatedEvent(
        response=_completed_event("resp_fin").response,
        sequence_number=0,
        type="response.created",
    )
    completed = _completed_event("resp_fin")
    completed.response.status = "incomplete"
    completed.response.incomplete_details = IncompleteDetails(reason="max_output_tokens")
    model = request_log.RequestLoggingModel(
        _Inner(stream_events=[created, completed]),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    async for _ in model.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
        pass

    event = captured[0]
    assert event.streaming is True
    assert event.time_to_first_token_ms is not None
    assert event.time_to_first_token_ms <= event.duration_ms
    assert event.finish_reason == "incomplete:max_output_tokens"

    captured.clear()
    plain = request_log.RequestLoggingModel(
        _Inner(stream_events=[created, _completed_event("resp_done")]),
        model_name="gpt-5",
        provider="openai",
        base_url=None,
    )
    async for _ in plain.stream_response(*_CALL_ARGS, **_CALL_KWARGS):
        pass
    assert captured[0].finish_reason is None or captured[0].finish_reason == "completed"


async def _noop_tool(_ctx: Any, _args: str) -> str:
    return ""


@pytest.mark.asyncio
async def test_openai_route_delegates_close() -> None:
    inner = _Inner(response=_openai_response("r"))
    model = request_log.RequestLoggingModel(
        inner, model_name="gpt-5", provider="openai", base_url=None
    )
    await model.close()
    assert inner.closed is True


# --------------------------------------------------------------------------- #
# failure_text                                                                 #
# --------------------------------------------------------------------------- #


def test_failure_text_appends_header_id_for_openai_errors() -> None:
    exc = _openai_status_error(403, "req_hdr_only", "blocked")
    text = request_log.failure_text(exc)
    assert text.endswith("[provider request id: req_hdr_only]")
    assert "blocked" in text


def test_failure_text_does_not_duplicate_body_id() -> None:
    exc = _anthropic_error(400, ANTHROPIC_BLOCK_BODY)
    text = request_log.failure_text(exc)
    assert text.count("req_011CVBodyOnly00") == 1
    assert "[provider request id" not in text


def test_failure_text_uses_litellm_exception_headers() -> None:
    exc = _anthropic_error(401, "bad key", {"request-id": "req_exc_hdr"})
    text = request_log.failure_text(exc)
    assert "bad key" in text
    assert text.endswith("[provider request id: req_exc_hdr]")


def test_extra_headers_openai_client_rides_the_observed_shared_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request_log.install()
    monkeypatch.setattr(_openai_shared, "_default_openai_client", None)
    settings = SimpleNamespace(api_key="k", api_base="https://gateway.example/v1")
    models._register_openai_client_with_headers(cast("Any", settings), {"X-Gateway-Feature": "svc"})
    client = _openai_shared.get_default_openai_client()
    assert client is not None
    assert client._client is shared_http_client()
    assert request_log.record_http_reply in client._client.event_hooks["response"]


def test_codex_client_is_observed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(codex, "get_valid_token", lambda: ("access", "acct"))
    client = codex.build_openai_client()
    assert request_log.record_http_reply in client._client.event_hooks["response"]
