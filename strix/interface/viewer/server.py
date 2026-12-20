"""HTTP adapter for the interactive viewer.

Rust enforces browser sessions and serves saved reports and bundled assets.
Python supplies the live application callbacks.
"""

from __future__ import annotations

import logging
from http.server import BaseHTTPRequestHandler
from typing import ClassVar

from strix.interface import viewer
from strix.interface.viewer import _ReportHandler


logger = logging.getLogger(__name__)


authorized_url = viewer.authorized_url
bundle_is_built = viewer.bundle_is_built
serve = viewer.serve
_open_browser = viewer._open_browser


_ViewerState = viewer._ViewerState


def _make_handler(state: _ViewerState) -> type[BaseHTTPRequestHandler]:
    class ViewerHandler(_ReportHandler, BaseHTTPRequestHandler):
        _viewer_state = state
        _post_handlers: ClassVar[dict[str, str]] = {"/api/agents/steer": "_handle_steer"}

        def _handle_steer(self) -> None:
            fields = self._checked_message()
            if fields is not None and state.steer_handler is not None:
                self._delivery_response(state.steer_handler(*fields))

    return ViewerHandler


__all__ = ["authorized_url", "bundle_is_built", "serve"]
