"""Native PDF handoff through the authenticated viewer, with a fake relay."""

from __future__ import annotations

import json
import os
import sys
from http.client import HTTPConnection
from io import BytesIO
from typing import TYPE_CHECKING
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from pypdf import PdfReader

from strix.interface.viewer import auth, native, server


if TYPE_CHECKING:
    from pathlib import Path


def deliver(directory: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[int, dict[str, str], Mock]:
    (directory / "run.json").write_text(
        '{"run_name":"sample","status":"completed","end_time":"now"}'
    )
    (directory / "vulnerabilities.json").write_text('[{"id":"1","title":"Inventory item"}]')
    monkeypatch.setattr(
        auth, "read_auth", lambda: {"token": "fixture", "email": "local@example.invalid"}
    )
    relay = Mock()
    monkeypatch.setattr(auth, "report_send", relay)
    monkeypatch.setitem(sys.modules, "strix.interface.viewer.report_pdf", None)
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


@pytest.mark.skipif(not os.getenv("STRIX_REPORT_BIN"), reason="requires the unified Rust binary")
def test_native_pdf_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    status, result, relay = deliver(tmp_path, monkeypatch)
    assert status == 200
    relay.assert_called_once()
    token, body, filename, run, target = relay.call_args.args
    assert (token, filename, run, target) == (
        "fixture",
        "strix-report-sample.pdf",
        "sample",
        "unknown target",
    )
    assert not relay.call_args.kwargs
    assert result["password"].encode() not in body
    pdf = PdfReader(BytesIO(body))
    assert pdf.is_encrypted
    assert pdf.decrypt("wrong") == 0
    assert pdf.decrypt(result["password"]) != 0
    assert "Inventory item" in pdf.pages[0].extract_text()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run.json", "vulnerabilities.json"]


def test_plaintext_never_reaches_relay(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", sys.executable)
    monkeypatch.setattr(native, "run_native", lambda *_: b"%PDF-1.7 unencrypted %%EOF")
    status, result, relay = deliver(tmp_path, monkeypatch)
    assert status == 503
    assert result["error"] == "pdf_generation_failed"
    relay.assert_not_called()
