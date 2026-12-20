from typing import Any

from agents.items import TResponseStreamEvent
from agents.models.interface import Model

from strix.config.tool_call_ids import TurnCallIdRewriter

class ResponseLimits:
    _inner: Model
    _max_tool_calls_per_turn: int
    _stream_idle_timeout: float | None
    _first_event_timeout: float | None
    _total_timeout: float | None
    def __init__(
        self,
        inner: Model,
        *,
        max_tool_calls_per_turn: int = ...,
        stream_idle_timeout: float | None = ...,
        first_event_timeout: float | None = ...,
        total_timeout: float | None = ...,
    ) -> None: ...
    def _limiter(self) -> TurnToolCallLimiter: ...
    def _log_dropped(self, limiter: TurnToolCallLimiter) -> None: ...

def guard_event(
    event: TResponseStreamEvent, rewriter: TurnCallIdRewriter, limiter: TurnToolCallLimiter
) -> TResponseStreamEvent | None: ...

class TurnToolCallLimiter:
    def __init__(self, limit: int) -> None: ...
    @property
    def dropped(self) -> int: ...
    @property
    def enabled(self) -> bool: ...
    def allow(self, item: Any) -> bool: ...
    def filter_items(self, items: list[Any]) -> list[Any]: ...
