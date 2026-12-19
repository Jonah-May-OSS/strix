from pathlib import Path
from typing import Any

import requests

from strix.config import load_settings as load_settings
from strix.interface import cloud_policy, display, platform_cli

read_record = platform_cli.read_record
payment_required_error = display.payment_required_error
topup_next_step = display.topup_next_step
topup_url = display.topup_url

EXIT_OK: int
EXIT_ERROR: int
EXIT_USAGE: int
EXIT_AUTH: int
EXIT_PAYMENT: int

TOPUP_COMMAND: str
BALANCE_COMMAND: str
_DEFAULT_TIMEOUT_S: int
_app_url_override: str | None
_timeout_s: float
_token_override_active: bool
_workspace_id_override: str | None

class CloudError(Exception):
    exit_code: int
    payload: Any
    next_step: str | None
    def __init__(
        self,
        message: str,
        *,
        exit_code: int = ...,
        payload: Any = None,
        next_step: str | None = None,
    ) -> None: ...

class CloudTransportError(CloudError): ...

configure = cloud_policy.configure
app_url = cloud_policy.app_url
api_token = cloud_policy.api_token
_validate_stored_token_origin = cloud_policy._validate_stored_token_origin
_validate_upload_url = cloud_policy._validate_upload_url
_parse_origin_url = cloud_policy._parse_origin_url
_origin = cloud_policy._origin
_is_loopback_host = cloud_policy._is_loopback_host
parsed = cloud_policy.parsed
check = cloud_policy.check

def request(
    method: str,
    path: str,
    *,
    token: str | None = None,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    stream: bool = False,
    idempotency_key: str | None = None,
) -> requests.Response: ...
def expected_workspace_id(*, token_override: bool) -> str | None: ...
def upload_file(signed_url: str, upload_token: str, path: Path) -> None: ...
