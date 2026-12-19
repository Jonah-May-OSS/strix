from typing import Any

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
