from collections.abc import Callable
from dataclasses import dataclass
from logging import Logger
from typing import Literal

import httpx

type FailureKind = Literal[
    "auth", "permission", "rate_limit", "server", "transport", "timeout", "protocol", "unknown"
]

@dataclass(frozen=True)
class FailureInfo:
    kind: FailureKind
    status: int | None = ...
    reason: str | None = ...
    retry_after: float | None = ...
    request_method: str | None = ...
    request_path: str | None = ...
    @property
    def retryable(self) -> bool: ...

def classify(exc: BaseException) -> FailureInfo: ...

class HttpStatusRecorder:
    async def __call__(self, response: httpx.Response) -> None: ...
    def take(self) -> FailureInfo | None: ...

def log_status(
    logger: Logger,
    name: str,
    failure: FailureInfo,
    event: Literal["skipped", "reviving", "offline", "retry", "quarantine"],
    attempt: int,
    delay: float = ...,
) -> None: ...
def session_label(name: str, dead: bool) -> str: ...
def unavailable_message(
    name: str, failure: FailureInfo, until: float | None, clock: Callable[[], float]
) -> str: ...
