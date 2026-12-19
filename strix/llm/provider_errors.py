"""Public type and native classifier for provider billing errors."""

from typing import Literal

from strix.telemetry.diagnostics import classify_provider_failure


__all__ = ["ProviderFailure", "classify_provider_failure"]


ProviderFailure = Literal["provider_quota"]
