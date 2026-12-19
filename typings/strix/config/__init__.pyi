from typing import Any, Literal

from strix.config.loader import (
    apply_config_override as apply_config_override,
)
from strix.config.loader import (
    load_settings as load_settings,
)
from strix.config.loader import (
    persist_current as persist_current,
)
from strix.config.settings import (
    ActionApprovalSettings as ActionApprovalSettings,
)
from strix.config.settings import ApiType
from strix.config.settings import (
    ContextSettings as ContextSettings,
)
from strix.config.settings import (
    DedupeSettings as DedupeSettings,
)
from strix.config.settings import (
    IntegrationSettings as IntegrationSettings,
)
from strix.config.settings import (
    LlmSettings as LlmSettings,
)
from strix.config.settings import (
    RuntimeSettings as RuntimeSettings,
)
from strix.config.settings import (
    Settings as Settings,
)
from strix.config.settings import (
    TelemetrySettings as TelemetrySettings,
)

__all__ = [
    "ActionApprovalSettings",
    "ContextSettings",
    "DedupeSettings",
    "IntegrationSettings",
    "LlmSettings",
    "RuntimeSettings",
    "Settings",
    "TelemetrySettings",
    "apply_config_override",
    "load_settings",
    "persist_current",
]

def normalize_case(value: Any) -> Any: ...
def split_effort_models(value: Any) -> Any: ...
def _bare_openai_name(model_name: str) -> str: ...
def _credentials_route(model_name: str) -> str: ...
def is_bedrock_route(model_name: str | None) -> bool: ...
def is_claude_model(model_name: str | None) -> bool: ...
def is_openrouter_model(model_name: str | None) -> bool: ...
def is_vercel_ai_gateway_model(model_name: str | None) -> bool: ...
def request_timeout_extra_args(timeout_s: float | None) -> dict[str, float] | None: ...

APP_ATTRIBUTION_HEADERS: dict[str, str]
OPENROUTER_ATTRIBUTION_HEADERS: dict[str, str]
SUBSCRIPTION_PREFIX: str

def attribution_headers(model_name: str | None) -> dict[str, str]: ...
def resolve_api_type(model_name: str, settings: Settings) -> ApiType: ...
def resolve_effort_models(main_model: str, settings: Settings) -> list[str]: ...
def model_supports_reasoning(model_name: str) -> bool: ...
def model_supports_images(model_name: str) -> bool: ...
def is_known_openai_bare_model(model_name: str) -> bool: ...
def _catalog_entry(model_name: str) -> dict[str, Any] | None: ...
def _catalog_supported_endpoints(model_name: str) -> list[str]: ...
def _prompt_cache_name_candidates(model_name: str) -> list[str]: ...
def subscription_model(model_name: str | None) -> str | None: ...
def auth_mode(model_name: str | None) -> Literal["api_key", "subscription"]: ...
def routes_through_litellm(model_name: str | None) -> bool: ...
def bedrock_route_supports_prompt_caching(model_name: str) -> bool: ...

_SUBAGENT_BUDGET_RESERVE: float

def _validate_budget(max_budget_usd: float | None) -> None: ...
def recomputed_budget_flags(
    cost: float,
    max_budget_usd: float | None,
    *,
    interactive: bool,
    budget_policy: Literal["pause", "stop"] = ...,
) -> tuple[bool, bool]: ...
def _crossed_stage(fraction: float, bands: tuple[float, ...]) -> int | None: ...
def parse_redirect_input(value: str) -> tuple[str | None, str | None]: ...
