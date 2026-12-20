from pathlib import Path
from typing import Any

from openai import AsyncOpenAI

from strix.config import SUBSCRIPTION_PREFIX as SUBSCRIPTION_PREFIX
from strix.config import auth_mode as auth_mode
from strix.config import parse_redirect_input as parse_redirect_input
from strix.config import subscription_model as subscription_model
from strix.config.subscription import build_authorize_url as build_authorize_url
from strix.config.subscription import create_state as create_state
from strix.config.subscription import exchange_code as exchange_code
from strix.config.subscription import generate_pkce as generate_pkce
from strix.config.subscription import get_valid_token as get_valid_token
from strix.config.subscription import refresh_tokens as refresh_tokens

AUTH_PATH: Path
REDIRECT_URI: str
PROVIDER: str
CLIENT_ID: str
AUTHORIZE_URL: str
TOKEN_URL: str
CALLBACK_HOST: str
CALLBACK_PORT: int
CALLBACK_PATH: str
SCOPE: str
CODEX_BASE_URL: str
ORIGINATOR: str
_TOKEN_TIMEOUT: int

class CodexAuthError(Exception):
    code: str
    def __init__(self, code: str, message: str | None = None) -> None: ...

class CodexContentGuardrailError(Exception):
    model: str
    original: BaseException | None
    def __init__(self, model: str, original: BaseException | None = None) -> None: ...

def as_guardrail(model: object, exc: BaseException) -> CodexContentGuardrailError | None: ...
async def close_events(events: Any) -> None: ...
async def fetch_response(
    model: object, args: tuple[Any, ...], stream: bool, kwargs: dict[str, Any]
) -> Any: ...
def read_record() -> dict[str, Any] | None: ...
def save_record(record: dict[str, Any]) -> None: ...
def is_authenticated() -> bool: ...
def logout() -> None: ...
def is_content_guardrail_error(exc: BaseException) -> bool: ...
def _post_form(payload: dict[str, str]) -> dict[str, Any]: ...
def build_openai_client() -> AsyncOpenAI: ...
def get_subscription_client() -> AsyncOpenAI: ...
def _account_id_from_jwt(token: str | None) -> str | None: ...
def _near_expiry(record: dict[str, Any]) -> bool: ...
def _record_from_token_response(
    data: dict[str, Any], refresh_fallback: str | None = ...
) -> dict[str, Any]: ...
