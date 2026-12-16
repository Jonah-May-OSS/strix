"""Terminal user interface. Saved approval history needs no live UI dependencies."""

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from strix.interface.tui.live_view import TuiLiveView

__all__ = ["TuiLiveView"]


def __getattr__(name: str) -> Any:
    if name == "TuiLiveView":
        from strix.interface.tui.live_view import TuiLiveView  # noqa: PLC0415 - lazy SDK import

        return TuiLiveView
    raise AttributeError(name)
