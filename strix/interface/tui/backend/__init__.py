"""Keep saved-history imports independent of the interactive server."""

from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from strix.interface.tui.backend.controller import TuiController
    from strix.interface.tui.backend.server import TuiBackendServer


__all__ = ["TuiBackendServer", "TuiController"]


def __getattr__(name: str) -> Any:
    if name == "TuiController":
        from strix.interface.tui.backend.controller import TuiController  # noqa: PLC0415

        return TuiController
    if name == "TuiBackendServer":
        from strix.interface.tui.backend.server import TuiBackendServer  # noqa: PLC0415

        return TuiBackendServer
    raise AttributeError(name)
