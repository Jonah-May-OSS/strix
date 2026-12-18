from collections.abc import Callable
from contextlib import AbstractContextManager

_MAX_UPSTREAM_RESPONSE_BYTES: int

class WalletUpstreamResponse:
    def __init__(self, status_code: int, body: bytes) -> None: ...
    @property
    def status_code(self) -> int: ...
    @property
    def body(self) -> bytes: ...

def wallet_payment_bridge(
    *,
    upstream_url: str,
    api_token: str,
    workspace_id: str | None = None,
    expected_body: bytes,
    timeout: float | None = None,
    response_observer: Callable[[WalletUpstreamResponse], None] | None = None,
) -> AbstractContextManager[str]: ...
