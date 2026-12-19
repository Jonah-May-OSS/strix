"""HTTP adapter for the interactive viewer.

Rust enforces browser sessions and serves saved reports and bundled assets.
Python supplies the live application callbacks and POST handlers.
"""

from __future__ import annotations

import logging
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import urlsplit

from strix.interface import viewer
from strix.interface.viewer import _ReportHandler


logger = logging.getLogger(__name__)


authorized_url = viewer.authorized_url
bundle_is_built = viewer.bundle_is_built
serve = viewer.serve
_open_browser = viewer._open_browser


_ViewerState = viewer._ViewerState


def _make_handler(state: _ViewerState) -> type[BaseHTTPRequestHandler]:
    policy = state.policy

    class ViewerHandler(_ReportHandler, BaseHTTPRequestHandler):
        _viewer_state = state
        server_version = "StrixViewer/1.0"

        def end_headers(self) -> None:
            for name, value in policy["headers"]:
                self.send_header(name, value)
            super().end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002
            # The default access and error logs can contain the bootstrap token.
            return

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            try:
                if not self._receive_body():
                    return
                # All POST routes, including anonymous analytics, require
                # this viewer's session before dispatch.
                if not self._has_session():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                    return
                if path == "/api/event":
                    self._handle_event()
                elif path in policy["relay"]["forms"]:
                    self._handle_form(policy["relay"]["forms"][path])
                elif path == "/api/auth/forget":
                    self._handle_forget()
                elif path == "/api/report/send":
                    self._handle_report_send()
                elif path == "/api/agents/steer":
                    self._handle_steer()
                elif path == "/api/approvals/decide":
                    self._handle_approval_decision()
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown endpoint"})
            except BrokenPipeError:
                logger.debug("viewer client disconnected during POST %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: POST %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

        # Cap on a steering message so a runaway client cannot flood the agent.
        _STEER_MESSAGE_MAX = 4000

        def _handle_approval_decision(self) -> None:
            if state.approval_decide is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "approvals_unavailable"})
                return
            body = self._read_body()
            approval_id, approved = body.get("approval_id"), body.get("approved")
            if (
                not isinstance(approval_id, str)
                or not approval_id.strip()
                or not isinstance(approved, bool)
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_decision"})
                return
            if body.get("run") not in (None, state.run_dir.name) or not state.reader.running(
                state.run_dir
            ):
                self._send_json(HTTPStatus.CONFLICT, {"error": "approvals_unavailable"})
                return
            if not state.approval_decide(approval_id, approved):
                self._send_json(
                    HTTPStatus.CONFLICT, {"error": "approval_already_settled_or_unknown"}
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_steer(self) -> None:
            body = self._read_body()
            agent_id = body.get("agent_id")
            message = body.get("message")
            if not isinstance(agent_id, str) or not agent_id.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_agent_id"})
                return
            if (
                not isinstance(message, str)
                or not message.strip()
                or len(message) > self._STEER_MESSAGE_MAX
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_message"})
                return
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
