"""Native PDF handoff through the authenticated viewer, with a fake relay."""

from __future__ import annotations

import json
import subprocess
from http.client import HTTPConnection
from typing import TYPE_CHECKING
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from strix.interface.viewer import native, server


if TYPE_CHECKING:
    from pathlib import Path


def deliver(directory: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[int, dict[str, str], Mock]:
    (directory / "run.json").write_text(
        '{"run_name":"sample","status":"completed","end_time":"now"}'
    )
    (directory / "vulnerabilities.json").write_text('[{"id":"1","title":"Inventory item"}]')
    monkeypatch.setattr(native, "is_verified", lambda: True)
    monkeypatch.setattr(native, "relay_url", lambda: "https://example.invalid")
    relay = Mock()
    monkeypatch.setattr(native, "viewer_relay", relay)
    httpd, url, token = server.serve(directory, open_browser=False)
    conn = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=15)
    try:
        conn.request("GET", f"/?token={token}")
        response = conn.getresponse()
        assert response.status == 200
        cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
        assert cookie
        response.read()
        conn.request(
            "POST",
            "/api/report/send",
            body=b"{}",
            headers={"Cookie": cookie, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        return response.status, json.loads(response.read()), relay
    finally:
        conn.close()
        httpd.shutdown()
        httpd.server_close()


def test_native_pdf_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    receipt = {"password": "x" * 32, "filename": "strix-report-sample.pdf"}
    bridge = Mock(return_value=json.dumps(receipt).encode())
    monkeypatch.setattr(native, "run_native", bridge)
    status, result, relay = deliver(tmp_path, monkeypatch)
    assert status == 200
    assert result == {"ok": True, **receipt}
    relay.assert_not_called()
    bridge.assert_called_once()
    args, data = bridge.call_args.args
    assert args[1:] == ["deliver", str(tmp_path), "--submit"]
    assert json.loads(data) == {
        "auth_path": str(native.AUTH_PATH),
        "app_url": "https://example.invalid",
        "strict": True,
    }
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run.json", "vulnerabilities.json"]


@pytest.mark.parametrize(
    ("response", "expected", "code"),
    [
        (b'{"error":"pdf_generation_failed"}', 503, "pdf_generation_failed"),
        (b'{"error":"reverify"}', 401, "reverify"),
        (b'{"error":"run_not_finished"}', 409, "run_not_finished"),
        (b"%PDF-1.7 unencrypted %%EOF", 502, "unavailable"),
        (None, 502, "unavailable"),
    ],
)
def test_delivery_never_retries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    response: bytes | None,
    expected: int,
    code: str,
) -> None:
    bridge = Mock(return_value=response)
    if response is None:
        bridge.side_effect = subprocess.TimeoutExpired("deliver", 120)
    monkeypatch.setattr(native, "run_native", bridge)
    status, result, relay = deliver(tmp_path, monkeypatch)
    assert status == expected
    assert result == {"error": code}
    bridge.assert_called_once()
    relay.assert_not_called()


def test_missing_native_renderer_stops_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    with pytest.raises(FileNotFoundError):
        native.deliver_report(tmp_path)
