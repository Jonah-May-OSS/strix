"""HTTP adapter for the interactive viewer.

Rust owns the bundled assets and saved-run lookups. The Python server supplies
browser session checks and callbacks that require the running application.
"""

from __future__ import annotations

import json
import logging
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from strix.interface.viewer import native
from strix.interface.viewer.native import ReportReader, deliver_report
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

    class ViewerHandler(BaseHTTPRequestHandler):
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
                if path.startswith("/api/"):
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

        def _receive_body(self) -> bool:
            # Consume bounded frames even for denials. Closing a socket with
            # unread bytes can discard the HTTP response on Windows.
            lengths = self.headers.get_all("Content-Length", [])
            length = lengths[0].strip() if lengths else "0"
            if (
                "Transfer-Encoding" in self.headers
                or len(lengths) > 1
                or not length.isascii()
                or not length.isdecimal()
                or len(length) > 20
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_length"})
                return False
            size = int(length)
            if size > policy["post_bytes"]:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "too_large"})
                return False
            self.connection.settimeout(10)
            try:
                self._raw_body = self.rfile.read(size)
            except TimeoutError:
                self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "timeout"})
                return False
            if len(self._raw_body) != size:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_length"})
                return False
            return True

        def _read_body(self) -> dict[str, Any]:
            try:
                body = json.loads(self._raw_body or b"{}")
            except (ValueError, RecursionError):
                return {}
            return body if isinstance(body, dict) else {}

        def _handle_event(self) -> None:
            body = self._read_body()
            event = body.get("event")
            if isinstance(event, str) and (plan := policy["events"].get(event.strip())):
                from strix.telemetry import posthog

                posthog.viewer_interaction(plan, body)
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()

        def _handle_api(self, path: str, query: dict[str, list[str]]) -> None:
            # The cross-run history list (/api/runs) unlocks its entries only for
            # a caller that holds this process's session capability *and* is
            # email verified, so merely reaching an exposed --host port never
            # leaks the run list (the payload still advertises the count as a
            # teaser).
            if path == "/api/runs":
                self._runs()
                return
            if path == "/api/capabilities":
                # Steering is only possible when the viewer shares a live scan's
                # coordinator + event loop (the TUI launcher wires a handler).
                self._send_json(HTTPStatus.OK, {"can_steer": state.steer_handler is not None})
                return
            if path == "/api/auth/status":
                self._handle_auth_status()
                return

            # All remaining GET endpoints expose run metadata or scan output.
            # Require the capability even for the run used to launch the viewer;
            # reachability of an exposed --host port must not grant data access.
            if not self._has_session():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
                return

            run_values = query.get("run")
            run_param = run_values[0] if run_values else None
            run_dir = state.reader.directory(state.run_dir, run_param)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return

            # Any run other than the one used to launch the viewer is part of the
            # email-gated history. The session check above applies to both paths;
            # verification adds a second gate for historical run data.
            if run_dir.resolve() != state.run_dir.resolve() and not native.is_verified():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unverified"})
                return

            if path == "/api/transcript":
                self._native_snapshot(run_dir, "transcript")
            elif path == "/api/approvals":
                live = (
                    run_dir.resolve() == state.run_dir.resolve()
                    and state.approval_state is not None
                    and state.approval_decide is not None
                    and state.reader.running(run_dir)
                )
                payload = state.approval_state() if live and state.approval_state else {}
                self._send_json(
                    HTTPStatus.OK,
                    {"pending": [], "can_decide": False, **payload},
                )
            else:
                self._native_snapshot(run_dir, path, query)

        def _runs(self) -> None:
            unlocked = self._has_session() and native.is_verified()
            self._native_snapshot(state.base_dir, "history" if unlocked else "locked")

        def _native_snapshot(
            self, run_dir: Path, kind: str, query: dict[str, list[str]] | None = None
        ) -> None:
            previous = self.headers.get("If-None-Match")
            try:
                if query is None:
                    tag, body = state.reader.snapshot(run_dir, kind, previous)
                else:
                    tag, body = state.reader.document(run_dir, kind, query, previous)
            except native.DocumentError as exc:
                self._send_json(HTTPStatus(exc.status), {"error": str(exc)})
                return
            except (OSError, ValueError):
                error = {
                    "transcript": "transcript unavailable",
                    "/api/findings": "findings unavailable",
                }.get(kind, "report unavailable")
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": error})
                return
            if body is None:
                self._unchanged(tag)
                return
            self._json_headers(HTTPStatus.OK, len(body), tag)
            self.wfile.write(body)

        def _unchanged(self, tag: str) -> None:
            self.send_response(HTTPStatus.NOT_MODIFIED)
            self.send_header("ETag", tag)
            self.end_headers()

        def _handle_auth_status(self) -> None:
            # The cached verified email is only disclosed to a caller holding this
            # process's session capability, so a cookie-less client on an exposed
            # --host port cannot read it; everyone else looks unverified.
            # Verification is reported through is_verified() so an expired record
            # is advertised as unverified -- otherwise the SPA would suppress
            # re-verification while history stays locked, stranding the user.
            if not self._has_session():
                self._send_json(HTTPStatus.OK, {"verified": False, "email": None})
                return
            self._send_json(HTTPStatus.OK, native.auth_status())

        def _handle_form(self, form: dict[str, Any]) -> None:
            body = self._read_body()
            # Keep unrelated browser data out of the one-shot relay pipe.
            fields = {k: body[k] for k in form["names"] if isinstance(body.get(k), str)}
            try:
                result = native.viewer_relay(kind=form["kind"], **fields)
            except native.InvalidFormError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": exc.code})
                return
            except native.RelayError as exc:
                self._send_relay_error(exc)
                return
            if form["kind"] == "feedback":
                from strix.telemetry import posthog

                posthog.viewer_feedback_submitted()
            self._send_json(HTTPStatus.OK, result)

        def _handle_forget(self) -> None:
            try:
                native.forget()
            except native.RelayError as exc:
                self._send_relay_error(exc)
                return
            self._send_json(HTTPStatus.OK, {"ok": True})

        def _handle_report_send(self) -> None:
            if not native.is_verified():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unverified"})
                return
            run_param = str(self._read_body().get("run") or "") or None
            run_dir = state.reader.directory(state.run_dir, run_param)
            if run_dir is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown run"})
                return

            try:
                # Rust checks completion before rendering or contacting the relay.
                password, filename = deliver_report(run_dir)
            except (OSError, ValueError) as exc:
                code = (
                    "pdf_unavailable"
                    if isinstance(exc, FileNotFoundError)
                    else "pdf_generation_failed"
                )
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": code})
                return
            except native.RelayError as exc:
                self._send_relay_error(exc)
                return
            # The password is returned only to a session-authorized browser.
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "password": password, "filename": filename},
            )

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

        def _send_relay_error(self, exc: native.RelayError) -> None:
            errors = policy["relay"]["errors"]
            code = exc.code if exc.code in errors else "unavailable"
            self._send_json(HTTPStatus(errors[code]), {"error": code})

        def _matches_token(self, values: list[str]) -> bool:
            # Keep capabilities in the HTTP host. Reject ambiguous credentials
            # and non-ASCII input before calling compare_digest on strings.
            return (
                len(values) == 1
                and values[0].isascii()
                and secrets.compare_digest(values[0], state.session_token)
            )

        def _has_session(self) -> bool:
            values = [
                value
                for header in self.headers.get_all("Cookie", [])
                for part in header.split(";")
                for name, sep, value in [part.strip().partition("=")]
                if sep and name == state.cookie_name
            ]
            return self._matches_token(values)

        def _handle_static(self, path: str, query: dict[str, list[str]]) -> None:
            try:
                content_type, content = state.reader.asset(unquote(path))
            except (OSError, ValueError):
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "viewer_unavailable"})
                return
            is_index = content_type.startswith("text/html")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(content)))
            if is_index and self._matches_token(query.get("token", [])):
                # Exchange the bootstrap token for the per-process session
                # capability. Issued only when the correct token is presented,
                # so a caller who merely reaches ``/`` never obtains it.
                # HttpOnly (JS never needs it; fetch sends it automatically) and
                # SameSite=Strict (never sent from a cross-site context).
                self.send_header(
                    "Set-Cookie",
                    f"{state.cookie_name}={state.session_token}; {policy['cookie_attributes']}",
                )
            self.end_headers()
            self.wfile.write(content)

        def _send_json(self, status: HTTPStatus, payload: Any, tag: str | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self._json_headers(status, len(body), tag)
            self.wfile.write(body)

        def _json_headers(self, status: HTTPStatus, length: int, tag: str | None) -> None:
            self.send_response(status)
            if tag:
                self.send_header("ETag", tag)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(length))
            self.end_headers()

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
