"""HTTP adapter for the interactive viewer.

Rust enforces browser sessions and serves saved reports and bundled assets.
Python supplies the live application callbacks.
"""

from __future__ import annotations

import logging
from http import HTTPStatus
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
        server_version = "StrixViewer/1.0"

        _post_handlers: ClassVar[dict[str, str]] = {"/api/agents/steer": "_handle_steer"}

        # Cap on a steering message so a runaway client cannot flood the agent.
        _STEER_MESSAGE_MAX = 4000

        def _handle_steer(self) -> None:
            fields = self._validated_message(self._STEER_MESSAGE_MAX)
            if fields is None:
                return
            agent_id, message = fields
            if state.steer_handler is None:
                # Standalone / finished-run viewing has no live scan to steer.
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "steering_unavailable"})
                return
            delivered = state.steer_handler(agent_id, message)
            if delivered:
                self._send_json(HTTPStatus.OK, {"ok": True})
            else:
                self._send_json(HTTPStatus.OK, {"ok": False, "error": "not_delivered"})

    return ViewerHandler


__all__ = ["authorized_url", "bundle_is_built", "serve"]
