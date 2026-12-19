from typing import Literal

from strix.telemetry.diagnostics import classify_provider_failure as classify_provider_failure

type ProviderFailure = Literal["provider_quota"]
