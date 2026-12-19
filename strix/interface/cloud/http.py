"""HTTP client for the managed Strix platform API (app.strix.ai)."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

import requests

from strix import config
from strix.interface import cloud_policy, display, platform_cli


if TYPE_CHECKING:
    from pathlib import Path


# Native policy callbacks use the same settings and profile providers as the transport.
load_settings = config.load_settings
read_record = platform_cli.read_record
payment_required_error = display.payment_required_error
topup_next_step = display.topup_next_step
topup_url = display.topup_url


_DEFAULT_TIMEOUT_S = 120
_app_url_override: str | None = None
_token_override_active = False
_workspace_id_override: str | None = None
_timeout_s: float = _DEFAULT_TIMEOUT_S

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_AUTH = 4
EXIT_PAYMENT = 5


TOPUP_COMMAND = "strix cloud billing topup --credits <count>"
BALANCE_COMMAND = "strix cloud billing credits"


class CloudError(Exception):
    """A failed cloud command. Carries the process exit code.

    `next_step` is a short recovery instruction that the runner prints on its
    own line after the error, so a person or an agent can act without reading
    the docs.
    """

    def __init__(
        self,
        message: str,
        *,
        exit_code: int = EXIT_ERROR,
        payload: Any = None,
        next_step: str | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.payload = payload
        self.next_step = next_step


class CloudTransportError(CloudError):
    """A request may have reached the platform, but no response was received."""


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
) -> requests.Response:
    url = f"{app_url()}/api/v1{path}"
    headers = {
        "Authorization": f"Bearer {api_token(token)}",
    }
    workspace_id = expected_workspace_id(token_override=token is not None)
    if workspace_id:
        headers["X-Strix-Workspace"] = workspace_id
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    try:
        response = requests.request(
            method,
            url,
            headers=headers,
            params={
                key: ("true" if value else "false") if isinstance(value, bool) else value
                for key, value in (query or {}).items()
                if value is not None
            }
            or None,
            json=body,
            timeout=_timeout_s,
            stream=stream,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise CloudTransportError(f"could not reach {app_url()}: {exc}") from exc
    return response


def expected_workspace_id(*, token_override: bool) -> str | None:
    """Pin every request in this process to the workspace selected at startup."""
    if _workspace_id_override:
        return _workspace_id_override
    if token_override or _token_override_active or os.environ.get("STRIX_API_TOKEN"):
        return None
    return None


def upload_file(signed_url: str, upload_token: str, path: Path) -> None:
    """Stream a file to a platform-issued storage URL."""
    _validate_upload_url(signed_url)
    response: requests.Response | None = None
    try:
        with path.open("rb") as stream:
            response = requests.put(
                signed_url,
                data=stream,
                headers={
                    "Authorization": f"Bearer {upload_token}",
                    "Content-Type": "application/zip",
                },
                timeout=_timeout_s,
                allow_redirects=False,
            )
    except (OSError, requests.RequestException) as exc:
        raise CloudError(f"source upload failed: {exc}") from exc
    try:
        cloud_policy._check_upload(response)
    finally:
        response.close()
