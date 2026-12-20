from collections.abc import AsyncGenerator, Awaitable, Callable

import httpx

class RefreshingBearerAuth(httpx.Auth):
    def __init__(
        self, token: str | None, refresh_token: Callable[[], Awaitable[str | None]]
    ) -> None: ...
    def _authorize(self, request: httpx.Request, token: str | None) -> None: ...
    def async_auth_flow(
        self, request: httpx.Request
    ) -> AsyncGenerator[httpx.Request, httpx.Response]: ...
