"""Tests for provider-reported LLM cost capture."""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import httpx
import litellm
import pytest
from litellm.types.utils import LlmProviders
from litellm.utils import ProviderConfigManager

from strix.config.models import (
    _configure_litellm_compatibility,
    _install_openrouter_stream_cost_capture,
)
from strix.core.hooks import ReportUsageHooks
from strix.llm import request_log
from strix.report.state import (
    ReportState,
    litellm_cost_callback,
    set_global_report_state,
    streamed_openrouter_costs,
)


if TYPE_CHECKING:
    from litellm.types.llms.openai import AllMessageValues


@pytest.fixture(autouse=True)
def _clear_streamed_costs() -> None:
    streamed_openrouter_costs.clear()


def test_streaming_logging_stays_enabled_for_cost_callback() -> None:
    with (
        patch.object(litellm, "disable_streaming_logging", new=True),
        patch("strix.config.models._register_litellm_cost_callback") as register,
    ):
        _configure_litellm_compatibility()
        assert litellm.disable_streaming_logging is False
        register.assert_called_once_with()


def test_openrouter_stream_handler_records_cost() -> None:
    _install_openrouter_stream_cost_capture()
    # Resolve the config the way LiteLLM does in production so we prove the
    # override is actually reachable through provider resolution, not just as a
    # directly-constructed class.
    config = ProviderConfigManager.get_provider_chat_config(
        model="moonshotai/kimi-k3", provider=LlmProviders.OPENROUTER
    )
    assert config is not None
    assert type(config).__name__ == "_StrixOpenrouterConfig"
    handler = config.get_model_response_iterator(streaming_response=iter([]), sync_stream=True)
    assert hasattr(handler, "chunk_parser")

    chunk = {
        "id": "gen-stream",
        "created": 1,
        "model": "moonshotai/kimi-k3",
        "choices": [{"index": 0, "delta": {"content": None}}],
        "usage": {"prompt_tokens": 89, "completion_tokens": 138, "cost": 0.0035055},
    }
    handler.chunk_parser(chunk)

    assert streamed_openrouter_costs.settle({}, SimpleNamespace(id="gen-stream")) == pytest.approx(
        0.0035055
    )


def test_openrouter_tallies_provider() -> None:
    _install_openrouter_stream_cost_capture()
    config = ProviderConfigManager.get_provider_chat_config(
        model="z-ai/glm-5.3", provider=LlmProviders.OPENROUTER
    )
    assert config is not None
    handler = config.get_model_response_iterator(streaming_response=iter([]), sync_stream=True)
    assert hasattr(handler, "chunk_parser")
    report_state = ReportState()
    report_state._llm_usage.zero_cost = False
    assert report_state.get_total_llm_usage()["cost"] == 0
    usage = {
        "prompt_tokens": 1000,
        "completion_tokens": 10,
        "cost": 0.002,
        "prompt_tokens_details": {"cached_tokens": 900},
    }
    with patch("strix.report.state.get_global_report_state", return_value=report_state):
        handler.chunk_parser(
            {
                "id": "gen-a",
                "created": 1,
                "model": "z-ai/glm-5.3",
                "provider": "Together",
                "choices": [{"index": 0, "delta": {"content": None}}],
                "usage": usage,
            }
        )
        # The rebuilt SDK response has lost the provider cost. Recover it once
        # from the stream and refresh the public snapshot without an SDK update.
        response = SimpleNamespace(id="gen-a", usage=SimpleNamespace(cost=None), _hidden_params={})
        with patch("litellm.completion_cost") as quote:
            litellm_cost_callback({"response_cost": None, "model": "z-ai/glm-5.3"}, response)
            quote.assert_not_called()
        assert report_state.get_total_llm_usage()["cost"] == 0.002
        assert streamed_openrouter_costs.settle({}, response) is None

        # Non-streamed replies (LLM_DISABLE_STREAMING) carry the same fields.
        reply = {
            "choices": [{"message": {"role": "assistant"}}],
            "provider": "Together",
            "usage": usage,
        }
        config.transform_response(
            "z-ai/glm-5.3",
            httpx.Response(200, json=reply),
            litellm.ModelResponse(),
            MagicMock(),
            {},
            [],
            {},
            {},
            None,
        )

    tally = report_state.get_total_llm_usage()["providers"]["Together"]
    assert tally["requests"] == 2
    assert tally["input_tokens"] == 2000
    assert tally["cached_tokens"] == 1800
    assert tally["cost"] == 0.004


def test_openrouter_request_carries_agent_session_id() -> None:
    _install_openrouter_stream_cost_capture()
    config = ProviderConfigManager.get_provider_chat_config(
        model="moonshotai/kimi-k3", provider=LlmProviders.OPENROUTER
    )
    assert config is not None
    messages: list[AllMessageValues] = [{"role": "user", "content": "hi"}]

    def body() -> dict[str, Any]:
        return config.transform_request("moonshotai/kimi-k3", messages, {}, {}, {})

    assert "session_id" not in body()
    token = request_log.bind_call_context("a1b2c3d4", "root")
    try:
        assert "session_id" not in body()
        with patch("strix.config.models.load_settings") as settings:
            settings.return_value.llm.openrouter_sticky_sessions = True
            session_id = body()["session_id"]
            assert str(uuid.UUID(session_id)) == session_id
            assert body()["session_id"] == session_id
    finally:
        request_log.reset_call_context(token)


def _openrouter_config() -> Any:
    _install_openrouter_stream_cost_capture()
    config = ProviderConfigManager.get_provider_chat_config(
        model="z-ai/glm-5.3", provider=LlmProviders.OPENROUTER
    )
    assert config is not None
    return config


def test_openrouter_records_upstream_of_stream_and_mid_stream_error() -> None:
    handler = _openrouter_config().get_model_response_iterator(
        streaming_response=iter([]), sync_stream=True
    )
    reply = request_log.HttpReply()
    token = request_log._http_reply.set(reply)
    try:
        handler.chunk_parser(
            {
                "id": "gen-a",
                "created": 1,
                "model": "z-ai/glm-5.3",
                "provider": "Relace",
                "choices": [{"index": 0, "delta": {"content": "x"}}],
            }
        )
        assert reply.upstream_provider == "Relace"
        assert reply.upstream_error_type is None
        with pytest.raises(Exception, match="incomplete tool call"):
            handler.chunk_parser(
                {
                    "id": "gen-a",
                    "provider": "Relace",
                    "error": {
                        "code": 400,
                        "message": "Generation stopped with an incomplete tool call.",
                        "metadata": {"error_type": "invalid_request"},
                    },
                }
            )
    finally:
        request_log._http_reply.reset(token)
    assert reply.upstream_provider == "Relace"
    assert reply.upstream_error_type == "invalid_request"


def test_openrouter_records_upstream_of_pre_stream_error() -> None:
    body = {
        "error": {
            "message": "Provider returned error",
            "code": 400,
            "metadata": {"raw": "...", "provider_name": "InferenceNet"},
        }
    }
    reply = request_log.HttpReply()
    token = request_log._http_reply.set(reply)
    try:
        _openrouter_config().get_error_class(json.dumps(body), 400, {})
        _openrouter_config().get_error_class("<html>502 Bad Gateway</html>", 502, {})
    finally:
        request_log._http_reply.reset(token)
    assert reply.upstream_provider == "InferenceNet"
    assert reply.upstream_error_type is None


async def test_tool_call_timings_land_in_run_record() -> None:
    hooks = ReportUsageHooks(model="m", record_tool_timings=True)
    context = SimpleNamespace(tool_call_id="call-1", context={"agent_id": "agent-1"})
    tool = SimpleNamespace(name="terminal_execute")
    state = ReportState.__new__(ReportState)
    state.run_record = {}
    try:
        set_global_report_state(state)
        await hooks.on_tool_start(context, MagicMock(), tool)  # type: ignore[arg-type]
        await hooks.on_tool_end(context, MagicMock(), tool, "ok")  # type: ignore[arg-type]
    finally:
        set_global_report_state(None)

    [entry] = state.run_record["tool_calls"]
    assert entry["agent_id"] == "agent-1"
    assert entry["tool"] == "terminal_execute"
    assert entry["duration_ms"] >= 0
