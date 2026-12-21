from collections.abc import AsyncIterator
from typing import Any

from agents.model_settings import ModelSettings
from agents.models.interface import Model
from agents.models.openai_responses import OpenAIResponsesModel
from agents.retry import ModelRetrySettings
from openai import AsyncOpenAI

from strix import config
from strix.config import codex
from strix.config.settings import ReasoningEffort
from strix.config.tool_call_limits import (
    ResponseLimits,
    guard_event,
    sanitize_input,
    split_model_prefix,
)
from strix.llm.request_log import _NonStreamingModel as _NonStreamingModel
from strix.telemetry import diagnostics

DEFAULT_MODEL_RETRY: ModelRetrySettings
_OPENROUTER_SESSION_IDS: dict[str, str]
_guard_event = guard_event
_sanitize_input = sanitize_input
_split_cached_prefix = split_model_prefix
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
provider_quota_pause = config.provider_quota_pause
_unless_out_of_quota = config.unless_out_of_quota
_retry_statusless_provider_errors = config.retry_statusless_provider_errors
StrixProvider = config.StrixProvider
_CredentialedLitellmProvider = config._CredentialedLitellmProvider
_routes_via_litellm = config.routes_via_litellm
configure_sdk_model_defaults = config.configure_sdk_model_defaults
configure_sdk_api_route = config.configure_sdk_api_route
_mirror_api_key_to_provider_env = config.mirror_api_key_to_provider_env
provider_for_model = config.provider_for_model
_configure_litellm_compatibility = config.configure_cost_callbacks
_configure_attribution = config.configure_attribution
_configure_extra_headers = config.configure_extra_headers
_merge_litellm_headers = config.merge_litellm_headers
_register_openai_client_with_headers = config.register_openai_client_with_headers
uses_chat_completions_tool_schema = config.uses_chat_completions_tool_schema
supports_strict_tool_schemas = config.supports_strict_tool_schemas
_is_azure_route = config._is_azure_route
_litellm_provider = diagnostics.litellm_provider
_register_litellm_cost_callback = diagnostics.register_cost_callback
_completed_stream_event = diagnostics._completed_stream_event
_response_usage = diagnostics._response_usage
_install_openrouter_stream_cost_capture = diagnostics.install_openrouter_stream_cost_capture

class _CodexResponsesModel(OpenAIResponsesModel):
    def __init__(
        self,
        model: str,
        openai_client: AsyncOpenAI,
        *,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> None: ...
    def _codex_settings(self, model_settings: ModelSettings) -> ModelSettings: ...
    def _as_guardrail(self, exc: BaseException) -> codex.CodexContentGuardrailError | None: ...
    def _guarded(self, events: Any) -> AsyncIterator[Any]: ...

class _TurnGuardModel(ResponseLimits, Model):
    def __init__(
        self,
        inner: Model,
        *,
        max_tool_calls_per_turn: int | None = None,
        stream_idle_timeout: float | None = None,
        first_event_timeout: float | None = None,
        total_timeout: float | None = None,
    ) -> None: ...

def _with_timeouts(
    stream: AsyncIterator[Any],
    *,
    idle: float | None = None,
    first_event: float | None = None,
    total: float | None = None,
) -> AsyncIterator[Any]: ...
async def _aclose(stream: AsyncIterator[Any]) -> None: ...
