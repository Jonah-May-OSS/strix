"""Native PDF handoff through the authenticated viewer, with a fake relay."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from http.client import HTTPConnection
from io import BytesIO
from typing import TYPE_CHECKING
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from pypdf import PdfReader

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
        cookie = (response.getheader("Set-Cookie") or "").split(";")[0]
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
    monkeypatch.setenv("STRIX_REPORT_BIN", sys.executable)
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
    monkeypatch.setenv("STRIX_REPORT_BIN", sys.executable)
    bridge = Mock(return_value=response)
    if response is None:
        bridge.side_effect = subprocess.TimeoutExpired("deliver", 120)
    monkeypatch.setattr(native, "run_native", bridge)
    status, result, relay = deliver(tmp_path, monkeypatch)
    assert status == expected
    assert result == {"error": code}
    bridge.assert_called_once()
    relay.assert_not_called()


@pytest.mark.skipif(not os.getenv("STRIX_REPORT_BIN"), reason="requires the unified Rust binary")
def test_pdf_text_and_fonts(tmp_path: Path) -> None:
    binary = os.environ["STRIX_REPORT_BIN"]
    for title in ("Résumé — € “review”", "Report Δοκιμή пример"):
        (tmp_path / "vulnerabilities.json").write_text(json.dumps([{"id": "1", "title": title}]))
        body = native.run_native(
            [binary, "pdf", str(tmp_path), "--password-stdin", "-o", "-"], b"local-test-password"
        )
        pdf = PdfReader(BytesIO(body))
        assert pdf.is_encrypted
        assert pdf.decrypt("wrong") == 0
        assert pdf.decrypt("local-test-password") != 0
        text = pdf.pages[0].extract_text()
        resources = pdf.pages[0]["/Resources"]
        assert isinstance(resources, dict)
        fonts = resources["/Font"]
        if title.startswith("Résumé"):
            assert len(body) < 10000
            assert set(fonts) == {"/F", "/B"}
            assert fonts["/B"]["/BaseFont"] == "/Helvetica-Bold"
        if title.startswith("Report") and "/U" not in fonts:
            assert r"\u{394}" in text
        else:
            assert title in text


@pytest.mark.skipif(not os.getenv("STRIX_REPORT_BIN"), reason="requires the unified Rust binary")
def test_invalid_report_stops_before_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "run.json").write_text('{"status":"completed","end_time":"now"}')
    (tmp_path / "vulnerabilities.json").write_text("[{}] trailing")
    monkeypatch.setattr(native, "relay_url", lambda: "https://example.invalid")
    path = tmp_path / "viewer-auth.json"
    path.write_text(
        json.dumps(
            {
                "email": "example@example.invalid",
                "token": "fixture",
                "verified_at": "2099-01-01T00:00:00Z",
                "relay": "https://example.invalid",
            }
        )
    )
    monkeypatch.setattr(native, "AUTH_PATH", path)
    with pytest.raises(ValueError, match="Native rendering failed"):
        native.deliver_report(tmp_path)


def test_missing_native_renderer_stops_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    with pytest.raises(FileNotFoundError):
        native.deliver_report(tmp_path)


@pytest.mark.skipif(not os.getenv("STRIX_REPORT_BIN"), reason="requires Rust reporter")
def test_native_saved_sections(tmp_path: Path) -> None:
    record = {
        "run_name": "Inventory review",
        "targets_info": [{"original": "catalog.example.invalid"}],
        "status": "completed",
        "scan_mode": "review",
        "start_time": "2026-12-01T10:00:00Z",
        "end_time": "2026-12-01T11:30:00Z",
        "scan_results": {
            "executive_summary": "Archived inventory",
            "methodology": "Records sampled",
            "technical_analysis": "Category review",
            "recommendations": "Keep a retention log",
        },
    }
    (tmp_path / "run.json").write_text(json.dumps(record))
    (tmp_path / "vulnerabilities.json").write_text(
        json.dumps([{"id": "a", "title": "One item", "description": "****** <b><i></b></i>"}])
    )

    def render() -> str:
        body = native.run_native(
            [os.environ["STRIX_REPORT_BIN"], "pdf", str(tmp_path), "--password-stdin", "-o", "-"],
            b"private-test-password",
        )
        pdf = PdfReader(BytesIO(body))
        assert pdf.decrypt("private-test-password")
        return "\n".join(page.extract_text() for page in pdf.pages)

    content = render()
    for expected in [
        "Inventory review",
        "catalog.example.invalid",
        "Archived inventory",
        "Records sampled",
        "Category review",
        "Keep a retention log",
        "****** <b><i></b></i>",
        "2026-12-01T11:30:00Z",
        "Duration: 1h 30m 0s",
    ]:
        assert expected in content
    (tmp_path / "penetration_test_report.md").write_text("# Final approved copy")
    content = render()
    assert "Final approved copy" in content
    assert "Archived inventory" not in content
