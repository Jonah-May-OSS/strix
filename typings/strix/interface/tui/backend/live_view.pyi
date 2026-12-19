from typing import Any

from strix.interface.tui.live_view import TuiLiveView as BaseLiveView

class TuiLiveView(BaseLiveView):
    def __init__(self) -> None: ...
    def record_approval(self, agent_id: str, content: str) -> None: ...
    def upsert_agent(  # type: ignore[override]
        self,
        agent_id: str,
        *,
        name: str | None = None,
        model: str | None = None,
        effort_fraction: str = "",
        parent_id: str | None = None,
        status: str | None = None,
        error_message: str | None = None,
    ) -> bool: ...
    def _append_event(
        self, agent_id: str, event_type: str, data: dict[str, Any], *, timestamp: str | None = None
    ) -> dict[str, Any]: ...
    def _bump_event(self, event: dict[str, Any], *, timestamp: str | None = None) -> None: ...
    def event_snapshot(self, *, limit: int | None = None) -> tuple[int, list[dict[str, Any]]]: ...
    def event_changes_since(self, cursor: int) -> tuple[int, list[dict[str, Any]]]: ...
