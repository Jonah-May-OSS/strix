from typing import Any

LOGIN_PROVIDER: str
_ACCEPTED_PROVIDERS: frozenset[str]

def run_auth(argv: list[str]) -> int: ...
def _finish(
    code: str | None,
    returned_state: str | None,
    verifier: str,
    expected_state: str,
    *,
    require_state: bool,
) -> dict[str, Any]: ...
def _render_callback_html() -> str: ...
