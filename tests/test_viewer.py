"""Tests for the local run viewer (strix.interface.viewer) and its path helpers."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from strix.interface.viewer import session
from strix.interface.viewer.server import serve


if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path


def _make_run(base: Path, name: str, *, status: str, end_time: str | None) -> Path:
    run_dir = base / "strix_runs" / name
    state_dir = run_dir / ".state"
    state_dir.mkdir(parents=True)
    record = {"run_name": name, "status": status, "end_time": end_time}
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    agents = {
        "statuses": {"root": "completed", "child": "running"},
        "names": {"root": "strix", "child": "recon"},
        "parent_of": {"root": None, "child": "root"},
    }
    (state_dir / "agents.json").write_text(json.dumps(agents), encoding="utf-8")
    return run_dir


def test_server_can_bind_all_ipv4_interfaces(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "remote", status="running", end_time=None)

    httpd, url, _ = serve(run_dir, host="0.0.0.0", open_browser=False)
    try:
        assert httpd.server_address[0] == "0.0.0.0"
        assert url == f"http://0.0.0.0:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(url: str, *, cookie: str | None = None) -> tuple[int, str, bytes]:
    headers = {"Cookie": cookie} if cookie else {}
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - localhost test server
    with urllib.request.urlopen(req) as resp:  # noqa: S310 - localhost test server  # nosec B310
        return resp.status, resp.headers.get("Content-Type", ""), resp.read()


def test_server_serves_api_and_static(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "served", status="completed", end_time="2026-01-01T00:00:00Z")

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        status, ctype, body = _get(f"{url}/api/run", cookie=cookie)
        assert status == 200
        assert "application/json" in ctype
        assert json.loads(body)["finished"] is True

        status, _, body = _get(f"{url}/api/transcript", cookie=cookie)
        assert {a["id"] for a in json.loads(body)["agents"]} == {"root", "child"}

        # Real asset is served.
        status, ctype, image = _get(f"{url}/logo.png")
        assert status == 200
        assert ctype == "image/png"
        assert image.startswith(b"\x89PNG")

        # Unknown non-API route falls back to index.html (SPA routing).
        status, ctype, body = _get(f"{url}/agents/root")
        assert status == 200
        assert b'<div id="root">' in body
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_viewer_applies_native_event_projection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run(tmp_path, "events", status="running", end_time=None)
    seen: list[tuple[str, dict[str, str]]] = []
    monkeypatch.setattr(
        "strix.telemetry.posthog._send", lambda name, props: seen.append((name, props))
    )
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        assert _post(url, "/api/event", {"event": "cta_clicked"})[0] == 403
        assert not seen
        events: list[Mapping[str, object]] = [
            {"event": "cta_clicked", "cta": " pr_reviews ", "surface": "sidebar"},
            {"event": "cta_clicked", "cta": "customer_id", "surface": "internal.host"},
            {"event": "email_submitted", "purpose": "private", "code": "123456"},
            {"event": "email_verified", "purpose": "report", "email": "private@example.org"},
            {"event": "agent_steered", "message": "private"},
            {"event": "feedback_submitted"},
            {"event": "not_a_real_event"},
            {"event": []},
        ]
        for body in events:
            assert _post(url, "/api/event", body, cookie=cookie)[0] == 204
        assert seen == [
            ("viewer_cta_clicked", {"cta": "pr_reviews", "surface": "sidebar"}),
            ("viewer_cta_clicked", {}),
            ("viewer_email_submitted", {}),
            ("viewer_email_verified", {"purpose": "report"}),
            ("viewer_agent_steered", {}),
        ]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_embedded_viewer_rejects_large_body_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run(tmp_path, "limited", status="running", end_time=None)
    sent: list[str] = []

    def capture(**action: str) -> dict[str, bool]:
        assert action["kind"] == "feedback"
        sent.append(action["message"])
        return {"ok": True}

    monkeypatch.setattr("strix.interface.viewer.native.viewer_relay", capture)
    monkeypatch.setattr("strix.telemetry.posthog.viewer_feedback_submitted", lambda: None)
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        for size, status in [(6000, 200), (65536, 413)]:
            assert (
                _post(
                    url, "/api/feedback", {"email": "a@b.com", "message": "a" * size}, cookie=cookie
                )[0]
                == status
            )
        assert sent == ["a" * 6000]  # Rust applies the delivery limit after handoff.
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_embedded_form_projection_and_error_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.interface.viewer import native  # noqa: PLC0415

    run_dir = _make_run(tmp_path, "forms", status="running", end_time=None)
    actions = []

    def capture(**action: str) -> dict[str, bool]:
        actions.append(action)
        if action["kind"] == "verify":
            raise native.RelayError("invalid_code")
        raise native.RelayError("provider private message")

    monkeypatch.setattr(native, "viewer_relay", capture)
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        form = {
            "email": " name@example.invalid ",
            "code": " 123 ",
            "message": "hidden",
            "auth_path": "ignored",
        }
        status, body = _post(url, "/api/auth/otp/start", form, cookie=cookie)
        assert status == 502 and json.loads(body) == {"error": "unavailable"}
        status, body = _post(url, "/api/auth/otp/verify", form, cookie=cookie)
        assert status == 403 and json.loads(body) == {"error": "invalid_code"}
        assert actions == [
            {"kind": "start", "email": " name@example.invalid "},
            {"kind": "verify", "email": " name@example.invalid ", "code": " 123 "},
        ]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_invalid_forms_rejected_by_real_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "strix.interface.viewer.native.relay_url", lambda: "https://example.invalid"
    )
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    run_dir = _make_run(tmp_path, "invalid", status="running", end_time=None)
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        cases: list[tuple[str, Mapping[str, object], str]] = [
            ("auth/otp/start", {"email": []}, "invalid_email"),
            ("auth/otp/verify", {"email": "x", "code": "  "}, "invalid_code"),
            ("feedback", {"email": "x", "message": 3}, "invalid_message"),
        ]
        for endpoint, fields, reason in cases:
            status, body = _post(url, f"/api/{endpoint}", fields, cookie=cookie)
            assert status == 400 and json.loads(body) == {"error": reason}
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_feedback_records_telemetry_on_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run(tmp_path, "fbtel", status="running", end_time=None)

    sent: list[bool] = []
    monkeypatch.setattr("strix.interface.viewer.native.viewer_relay", lambda **_kw: {"ok": True})
    monkeypatch.setattr(
        "strix.telemetry.posthog.viewer_feedback_submitted", lambda: sent.append(True)
    )

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        # A successful, session-holding submission relays and records telemetry.
        status, _ = _post(
            url, "/api/feedback", {"email": "a@b.com", "message": "hi"}, cookie=cookie
        )
        assert status == 200
        assert sent == [True]

        # A cookie-less caller is rejected and records nothing.
        sent.clear()
        status, _ = _post(url, "/api/feedback", {"email": "a@b.com", "message": "hi"})
        assert status == 403
        assert sent == []
    finally:
        httpd.shutdown()
        httpd.server_close()


def _post(
    url: str, path: str, payload: Mapping[str, object], *, cookie: str | None = None
) -> tuple[int, bytes]:
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(  # noqa: S310 - localhost test server
        url + path, data=json.dumps(payload).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _session_cookie(url: str, token: str) -> str:
    """Bootstrap a session via the tokened URL and return its ``name=value`` cookie."""
    bootstrap = f"{url}/?token={token}"
    with urllib.request.urlopen(bootstrap) as resp:  # noqa: S310 - localhost test server  # nosec B310
        raw = str(resp.headers.get("Set-Cookie", ""))
    return raw.split(";", 1)[0]


def _cookie_name(url: str) -> str:
    """The per-server session cookie name, derived from the bound port."""
    return f"strix_viewer_session_{urlsplit(url).port}"


def _get_status(url: str, *, cookie: str | None = None) -> int:
    headers = {"Cookie": cookie} if cookie else {}
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - localhost test server
    try:
        with urllib.request.urlopen(req) as resp:  # noqa: S310  # nosec B310
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def test_capability_issued_only_for_tokened_bootstrap(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "cookie", status="running", end_time=None)

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        # A bare index load -- all a reachable client can do -- hands out nothing.
        with urllib.request.urlopen(url + "/") as resp:  # noqa: S310  # nosec B310
            assert resp.headers.get("Set-Cookie") is None

        # A wrong token is likewise refused the capability.
        with urllib.request.urlopen(f"{url}/?token=wrong") as resp:  # noqa: S310  # nosec B310
            assert resp.headers.get("Set-Cookie") is None

        # Only the correct bootstrap token mints the session cookie.
        with urllib.request.urlopen(f"{url}/?token={token}") as resp:  # noqa: S310  # nosec B310
            cookie = str(resp.headers.get("Set-Cookie", ""))
        assert f"{_cookie_name(url)}=" in cookie
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie

        for suffix in (f"?token={token}&token=", f"?token={token}&token={token}", "?token=%C3%A9"):
            with urllib.request.urlopen(f"{url}/{suffix}") as resp:  # noqa: S310  # nosec B310
                assert resp.headers.get("Set-Cookie") is None
        pair = cookie.split(";", 1)[0]
        assert _get_status(url + "/api/run", cookie=f"{pair}; {pair}") == 403
        assert _get_status(url + "/api/run", cookie=f"{_cookie_name(url)}=é") == 403

        # Static assets never carry it.
        with urllib.request.urlopen(url + "/logo.png") as resp:  # noqa: S310  # nosec B310
            assert resp.headers.get("Set-Cookie") is None
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_unauthorized_client_cannot_acquire_capability(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "exposed", status="running", end_time=None)

    delivered: list[tuple[str, str]] = []

    def handler(agent_id: str, message: str) -> bool:
        delivered.append((agent_id, message))
        return True

    httpd, url, _ = serve(run_dir, open_browser=False, steer_handler=handler)
    try:
        # A direct network client can reach the page but is handed no capability,
        # so replaying an empty/guessed cookie cannot steer a live scan.
        with urllib.request.urlopen(url + "/") as resp:  # noqa: S310  # nosec B310
            assert resp.headers.get("Set-Cookie") is None
        status, _ = _post(
            url,
            "/api/agents/steer",
            {"agent_id": "root", "message": "pwn"},
            cookie=f"{_cookie_name(url)}=",
        )
        assert status == 403
        assert delivered == []
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_run_data_requires_session(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "private", status="completed", end_time="2026-01-01T00:00:00Z")

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        for path in ("/api/run", "/api/vulnerabilities", "/api/report", "/api/transcript"):
            assert _get_status(url + path) == 403, path
            assert _get_status(url + path, cookie=f"{_cookie_name(url)}=wrong") == 403, path
            assert _get_status(url + path, cookie=cookie) == 200, path
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_viewer_privacy_headers_and_access_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    run_dir = _make_run(tmp_path, "framed", status="running", end_time=None)

    caplog.set_level("DEBUG", logger="strix.interface.viewer.server")
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        _session_cookie(url, token)
        assert token not in caplog.text
        for path in ("/", "/api/run"):
            try:
                headers = urllib.request.urlopen(url + path, timeout=5).headers  # noqa: S310
            except urllib.error.HTTPError as exc:
                headers = exc.headers
            assert headers.get("X-Frame-Options") == "DENY", path
            assert (
                headers.get("Content-Security-Policy") == "frame-ancestors 'none'; base-uri 'none'"
            ), path
            assert headers.get_all("Cache-Control") == ["private, no-store"]
            assert headers.get("Referrer-Policy") == "no-referrer"
            assert headers.get("X-Content-Type-Options") == "nosniff"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_auth_status_reflects_expiry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = _make_run(tmp_path, "status", status="running", end_time=None)

    verified = {"value": True}
    monkeypatch.setattr(
        "strix.interface.viewer.native.auth_status",
        lambda: {"email": "a@b.com", "verified": verified["value"]},
    )

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        _, _, body = _get(f"{url}/api/auth/status", cookie=cookie)
        assert json.loads(body) == {"verified": True, "email": "a@b.com"}

        # Once expired, status must advertise unverified so the SPA re-prompts.
        verified["value"] = False
        _, _, body = _get(f"{url}/api/auth/status", cookie=cookie)
        assert json.loads(body)["verified"] is False

        # A cookie-less caller never sees the cached email or verified state.
        verified["value"] = True
        _, _, body = _get(f"{url}/api/auth/status")
        assert json.loads(body) == {"verified": False, "email": None}
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_auth_mutations_require_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = _make_run(tmp_path, "authmut", status="running", end_time=None)
    forgotten = {"value": False}
    monkeypatch.setattr(
        "strix.interface.viewer.native.forget", lambda: forgotten.update(value=True)
    )

    httpd, url, _ = serve(run_dir, open_browser=False)
    try:
        for path in ("/api/auth/forget", "/api/auth/otp/start", "/api/auth/otp/verify"):
            status, _ = _post(url, path, {"email": "a@b.com", "code": "123456"})
            assert status == 403, path
        assert forgotten["value"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_steer_requires_session_cookie(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "steer", status="running", end_time=None)

    delivered: list[tuple[str, str]] = []

    def handler(agent_id: str, message: str) -> bool:
        delivered.append((agent_id, message))
        return True

    httpd, url, token = serve(run_dir, open_browser=False, steer_handler=handler)
    try:
        body = {"agent_id": "root", "message": "focus on auth"}
        # No cookie: rejected before reaching the live coordinator.
        status, _ = _post(url, "/api/agents/steer", body)
        assert status == 403
        assert delivered == []

        # With the session cookie the message is delivered.
        status, raw = _post(url, "/api/agents/steer", body, cookie=_session_cookie(url, token))
        assert status == 200
        assert json.loads(raw)["ok"] is True
        assert delivered == [("root", "focus on auth")]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_report_send_requires_session_cookie(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run(tmp_path, "report", status="completed", end_time="2026-01-01T00:00:00Z")

    # A verified machine token exists, but that alone must not authorize a caller.
    monkeypatch.setattr("strix.interface.viewer.native.is_verified", lambda: True)

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        # No cookie: forbidden before the machine token is ever consulted.
        status, _ = _post(url, "/api/report/send", {})
        assert status == 403

        # With the cookie the request clears the session gate; it then reaches
        # the run resolver, so an unknown run is a 404 rather than a 403.
        status, _ = _post(
            url, "/api/report/send", {"run": "does-not-exist"}, cookie=_session_cookie(url, token)
        )
        assert status == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_report_send_rejects_live_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A running scan would only produce a partial report, so the endpoint must
    # fail closed even for a verified, session-holding caller.
    run_dir = _make_run(tmp_path, "live", status="running", end_time=None)
    monkeypatch.setattr("strix.interface.viewer.native.is_verified", lambda: True)

    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        status, _ = _post(url, "/api/report/send", {}, cookie=_session_cookie(url, token))
        assert status == 409
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_historical_run_data_requires_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched = _make_run(tmp_path, "launched", status="completed", end_time="2026-01-01T00:00:00Z")
    _make_run(tmp_path, "other", status="completed", end_time="2026-01-01T00:00:00Z")

    verified = {"value": False}
    monkeypatch.setattr("strix.interface.viewer.native.is_verified", lambda: verified["value"])

    httpd, url, token = serve(launched, open_browser=False)
    try:
        # The launched run needs the session capability, but not email verification.
        assert _get_status(f"{url}/api/run") == 403
        cookie = _session_cookie(url, token)
        assert _get_status(f"{url}/api/run", cookie=cookie) == 200

        # A different run needs the session capability first: a cookie-less
        # caller is forbidden even once the machine is verified.
        verified["value"] = True
        assert _get_status(f"{url}/api/run?run=other") == 403

        # With the cookie but not verified, the history gate returns 401.
        verified["value"] = False
        assert _get_status(f"{url}/api/run?run=other", cookie=cookie) == 401

        # With both the cookie and verification, the historical run resolves.
        verified["value"] = True
        assert _get_status(f"{url}/api/run?run=other", cookie=cookie) == 200
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_runs_list_requires_session_and_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched = _make_run(tmp_path, "launched", status="completed", end_time="2026-01-01T00:00:00Z")
    _make_run(tmp_path, "other", status="completed", end_time="2026-01-01T00:00:00Z")

    monkeypatch.setattr("strix.interface.viewer.native.is_verified", lambda: True)

    def _runs(cookie: str | None) -> dict[str, object]:
        headers = {"Cookie": cookie} if cookie else {}
        req = urllib.request.Request(f"{url}/api/runs", headers=headers)  # noqa: S310
        with urllib.request.urlopen(req) as resp:  # noqa: S310 - localhost test server  # nosec B310
            return dict(json.loads(resp.read()))

    httpd, url, token = serve(launched, open_browser=False)
    try:
        # A cookie-less caller (even with the machine verified) only sees the
        # teaser count, never the run entries.
        payload = _runs(None)
        assert payload["locked"] is True
        assert payload["count"] == 2
        assert payload["runs"] == []

        # With the session cookie and verification, the entries unlock.
        payload = _runs(_session_cookie(url, token))
        assert payload["locked"] is False
        assert {r["name"] for r in payload["runs"]} == {"launched", "other"}  # type: ignore[attr-defined]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_concurrent_servers_use_distinct_cookies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cookies are host-scoped, not port-scoped: two viewers on 127.0.0.1 must
    not share a cookie slot, and one server's cookie must not pass the other's
    session gate."""
    run_a = _make_run(tmp_path / "a", "run-a", status="running", end_time=None)
    run_b = _make_run(tmp_path / "b", "run-b", status="running", end_time=None)
    monkeypatch.setattr(
        "strix.interface.viewer.native.auth_status",
        lambda: {"verified": True, "email": "user@example.invalid"},
    )

    httpd_a, url_a, token_a = serve(run_a, open_browser=False)
    httpd_b, url_b, token_b = serve(run_b, open_browser=False)
    try:
        cookie_a = _session_cookie(url_a, token_a)
        cookie_b = _session_cookie(url_b, token_b)

        # The two servers mint differently named cookies, so a browser stores both.
        assert cookie_a.split("=", 1)[0] == _cookie_name(url_a)
        assert cookie_b.split("=", 1)[0] == _cookie_name(url_b)
        assert cookie_a.split("=", 1)[0] != cookie_b.split("=", 1)[0]

        def _status(url: str, cookie: str) -> dict[str, object]:
            _, _, body = _get(f"{url}/api/auth/status", cookie=cookie)
            return dict(json.loads(body))

        # Each server honors its own cookie...
        assert _status(url_a, cookie_a)["verified"] is True
        assert _status(url_b, cookie_b)["verified"] is True
        # ...but treats the other server's cookie as session-less.
        assert _status(url_a, cookie_b)["verified"] is False
        assert _status(url_b, cookie_a)["verified"] is False
        # Even both cookies together (what a real browser would send) only
        # match the token minted by the receiving server.
        both = f"{cookie_a}; {cookie_b}"
        assert _status(url_a, both)["verified"] is True
        assert _status(url_b, both)["verified"] is True
    finally:
        httpd_a.shutdown()
        httpd_a.server_close()
        httpd_b.shutdown()
        httpd_b.server_close()


def test_server_rejects_path_traversal(tmp_path: Path) -> None:
    run_dir = _make_run(tmp_path, "guard", status="completed", end_time="2026-01-01T00:00:00Z")
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret", encoding="utf-8")

    httpd, url, _ = serve(run_dir, open_browser=False)
    try:
        # A traversal target must never leak the file; it falls back to index.html.
        _, _, body = _get(f"{url}/..%2f..%2fsecret.txt")
        assert b"top secret" not in body
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_missing_native_reporter_returns_actionable_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _make_run(tmp_path, "finished", status="completed", end_time="2026-01-01T00:00:00Z")
    monkeypatch.setattr("strix.interface.viewer.native.is_verified", lambda: True)
    httpd, url, token = serve(run_dir, open_browser=False)
    try:
        cookie = _session_cookie(url, token)
        monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
        status, body = _post(url, "/api/report/send", {}, cookie=cookie)
        assert status == 503
        assert json.loads(body)["error"] == "pdf_unavailable"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_viewer_serve_export() -> None:
    from strix.interface.viewer import serve as public_serve  # noqa: PLC0415

    assert public_serve is serve


@pytest.mark.parametrize("enabled", [True, False])
def test_standalone_viewer_passes_only_startup_context(
    monkeypatch: pytest.MonkeyPatch,
    *,
    enabled: bool,
) -> None:
    send = Mock()
    monkeypatch.setattr("strix.telemetry.events.run_native", send)
    monkeypatch.setattr(
        "strix.config.load_settings",
        lambda: SimpleNamespace(telemetry=SimpleNamespace(enabled=True)),
    )
    for key in ("HTTPS_PROXY", "ALL_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(key, raising=False)
        monkeypatch.delenv(key.lower(), raising=False)
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    monkeypatch.setenv("STRIX_TELEMETRY", "1" if enabled else "0")
    output = io.BytesIO(b'{"message":"test","url":"local","open_browser":false,"live":false}\n')
    request = io.BytesIO()
    child = SimpleNamespace(stdout=output, stdin=request, wait=lambda: 0)
    assert session._host(child, []) == 0
    config = json.loads(request.getvalue())
    if enabled:
        assert set(config["analytics"]) == {"enabled", "strict", "session", "properties"}
        assert config["analytics"]["strict"]
        assert set(config["analytics"]["properties"]) == {"os", "arch", "python", "strix_version"}
    else:
        assert config["analytics"] is None
    send.assert_not_called()
