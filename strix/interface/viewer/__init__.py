"""Local web viewer for Strix runs.

Serves a prebuilt single-page app that renders a run (live or finished) read
directly from the run's on-disk files. No cloud dependency, no file picker.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from strix.interface.viewer.server import serve


def __getattr__(name: str) -> Any:
    if name == "serve":
        return import_module("strix.interface.viewer.server").serve
    raise AttributeError(name)


__all__ = ["serve"]
