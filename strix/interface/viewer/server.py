"""HTTP adapter for the interactive viewer.

Rust enforces browser sessions and serves saved reports and bundled assets.
Python owns the HTTP server and callbacks that require the running application.
"""

from __future__ import annotations

import logging
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlsplit

from strix.interface.viewer import _ReportHandler, native
from strix.interface.viewer.native import ReportReader
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


logger = logging.getLogger(__name__)


def bundle_is_built() -> bool:
    return native.executable("strix-report", "STRIX_REPORT_BIN") is not None


class _ViewerState:
    def __init__(
        self,
        run_dir: Path,
        steer_handler: Callable[[str, str], bool] | None = None,
        approval_state: Callable[[], dict[str, Any]] | None = None,
        approval_decide: Callable[[str, bool], bool] | None = None,
    ) -> None:
        self.run_dir = run_dir
        self.reader = ReportReader()
        # The strix_runs directory that holds the launched run; used to
        # enumerate and resolve other runs for the history list.
        self.base_dir = run_dir.parent
        # Set only when the viewer runs inside a live scan process (the TUI
        # launcher), which can deliver a message to a running agent. Absent for
        # standalone ``strix view`` / finished runs, so steering is unavailable.
        self.steer_handler = steer_handler
        self.approval_state = approval_state
        self.approval_decide = approval_decide
        # Unguessable per-process capability. It is minted here, printed/opened
        # for the operator who started the server (see ``authorized_url``), and
        # exchanged for a session cookie only when presented on the initial page
        # load. It is the request-level authorization the review asked for:
        # reachability of the port (e.g. when bound with ``--host``) is not
        # enough to read run data, steer a live scan, trigger a report, or
        # browse history -- the token is never handed to a caller who merely
        # reaches ``/``.
        self.session_token = secrets.token_urlsafe(32)
        self.policy = local_policy("viewer_policy")
        self.cookie_name = ""  # Set after binding the port.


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

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            try:
                if path == "/api/capabilities":
                    self._send_json(HTTPStatus.OK, {"can_steer": state.steer_handler is not None})
                elif path.startswith("/api/"):
                    self._handle_api(path, parse_qs(parts.query))
                else:
                    self._handle_static(path, parse_qs(parts.query, keep_blank_values=True))
            except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                # The browser closed the connection mid-response (e.g. it
                # navigated away between polls). Not an error.
                logger.debug("viewer client disconnected during %s", path)
            except Exception:
                # A bad request must never kill the worker thread.
                logger.exception("viewer request failed: %s", path)
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal error"})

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

        def _approval_status(self, run_dir: Path, current: bool) -> None:
            live = (
                current
                and state.approval_state is not None
                and state.approval_decide is not None
                and state.reader.running(run_dir)
            )
            payload = state.approval_state() if live and state.approval_state else {}
            self._send_json(HTTPStatus.OK, {"pending": [], "can_decide": False, **payload})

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


def authorized_url(base_url: str, token: str) -> str:
    """URL that bootstraps the viewer session for the operator.

    Presenting ``token`` on the initial page load is what mints the session
    cookie, so this URL is printed / opened only for the operator who started
    the server. Sharing it (rather than the bare ``base_url``) is what lets a
    trusted remote user authorize when the viewer is exposed with ``--host``.
    """
    return f"{base_url}/?{urlencode({'token': token})}"


def serve(
    run_dir: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = True,
    steer_handler: Callable[[str, str], bool] | None = None,
    approval_state: Callable[[], dict[str, Any]] | None = None,
    approval_decide: Callable[[str, bool], bool] | None = None,
) -> tuple[ThreadingHTTPServer, str, str]:
    """Start the viewer server on a background thread; return (server, url, token).

    ``url`` is the bare base; pass it through ``authorized_url(url, token)`` to
    build the operator link that authorizes the browser.

    Binds an ephemeral port by default. If a fixed ``port`` is requested but in
    use, falls back to an ephemeral port. The TUI owns this server's lifetime.

    ``steer_handler`` is supplied only by the in-TUI launcher, which runs inside
    the live scan process and can forward a message to a running agent. Without
    a handler, steering is reported unavailable.
    """
    state = _ViewerState(
        run_dir=run_dir,
        steer_handler=steer_handler,
        approval_state=approval_state,
        approval_decide=approval_decide,
    )
    handler = _make_handler(state)

    try:
        httpd = ThreadingHTTPServer((host, port), handler)
    except OSError:
        if port == 0:
            raise
        logger.info("viewer port %s unavailable, falling back to an ephemeral port", port)
        httpd = ThreadingHTTPServer((host, 0), handler)

    httpd.daemon_threads = True
    bound_port = int(httpd.server_address[1])
    state.cookie_name = f"{state.policy['cookie_prefix']}{bound_port}"
    url = f"http://{host}:{bound_port}"

    def serve_until_shutdown() -> None:
        try:
            httpd.serve_forever()
        finally:
            state.reader.close()

    thread = threading.Thread(target=serve_until_shutdown, name="strix-viewer", daemon=True)
    thread.start()

    if open_browser:
        _open_browser(authorized_url(url, state.session_token))

    return httpd, url, state.session_token


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001 - launching the browser is best-effort
        logger.debug("could not open the viewer browser")


__all__ = ["authorized_url", "bundle_is_built", "serve"]
