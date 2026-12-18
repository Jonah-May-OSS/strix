from __future__ import annotations

import json
from http.client import HTTPConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from strix.interface.viewer import native, server


def put(directory: Path, rows: list[dict[str, Any]]) -> None:
    tmp = directory / "new.json"
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(directory / "vulnerabilities.json")


@pytest.mark.parametrize(
    "bad", [b"not-a-tag\t{}\n", b'"1234567890abcdef"\t\n', b'"1234567890abcdef"\t[]\n']
)
def test_rejects_invalid_page_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: bytes
) -> None:
    pages = native.ReportReader()
    monkeypatch.setattr(pages.pipe, "exchange", lambda *_: bad)
    with pytest.raises(ValueError):
        pages.document(tmp_path, "/api/findings", {}, None)


def test_etags_follow_access_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("current", "old"):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "run.json").write_text('{"status":"completed","end_time":"today"}')
        put(directory, [{"id": name}])
    run = tmp_path / "current"
    verified = True
    monkeypatch.setattr(native, "is_verified", lambda: verified)
    httpd, url, token = server.serve(run, open_browser=False)

    def get(path: str, cookie: str = "", tag: str = "") -> tuple[int, str, bytes]:
        conn = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=5)
        try:
            conn.request("GET", path, headers={"Cookie": cookie, "If-None-Match": tag})
            resp = conn.getresponse()
            return (
                resp.status,
                resp.getheader("ETag") or resp.getheader("Set-Cookie") or "",
                resp.read(),
            )
        finally:
            conn.close()

    try:
        cookie = get(f"/?token={token}")[1].split(";")[0]
        for path in ("/api/findings?page=0", "/api/run?viewer=1", "/api/report", "/api/transcript"):
            status, tag, body = get(path, cookie)
            assert status == 200 and tag and body
            assert get(path, cookie, tag) == (304, tag, b"")
            assert get(path, "", tag)[0] == 403
        for endpoint in ("/api/runs", "/api/vulnerabilities"):
            status, tag, body = get(endpoint, cookie)
            assert status == 200 and tag and body
            assert get(endpoint, cookie, tag) == (304, tag, b"")
        status, locked_tag, locked_body = get("/api/runs", "", get("/api/runs", cookie)[1])
        assert status == 200 and json.loads(locked_body) == {"locked": True, "count": 2, "runs": []}
        assert get("/api/runs", cookie, locked_tag)[0] == 200
        old_report = get("/api/report?run=old", cookie)[1]
        assert get("/api/report", cookie, old_report)[0] == 200
        history = "/api/findings?run=old&page=1"
        status, tag, body = get(history, cookie)
        assert status == 200 and json.loads(body)["items"][0]["id"] == "old"
        verified = False
        assert get(history, cookie, tag)[0] == 401
        assert get("/api/report?run=old", cookie, old_report)[0] == 401
        assert get("/api/findings?page=-1", cookie)[0] == 400
        assert get("/api/findings?page=abc", cookie)[0] == 400
        assert json.loads(get("/api/vulnerabilities", cookie)[2]) == [{"id": "current"}]
        tag = get("/api/transcript", cookie)[1]
        (run / ".state").mkdir()
        (run / ".state/agents.db-wal").touch()
        assert get("/api/transcript", cookie, tag)[0] == 200
        tag = get("/api/findings", cookie)[1]
        put(run, [{"id": "updated"}])
        assert json.loads(get("/api/findings", cookie, tag)[2])["items"][0]["id"] == "updated"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_document_pipe_only_receives_selectors_and_recovers_after_bad_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reader = native.ReportReader()
    exchange = reader.pipe.exchange
    frames = []

    def capture(binary: Path, request: bytes) -> bytes:
        assert b"private" not in request
        frames.append(request)
        return exchange(binary, request)

    monkeypatch.setattr(reader.pipe, "exchange", capture)
    put(tmp_path, [{"id": "fixture", "severity": "high"}])
    monkeypatch.setattr(Path, "read_text", lambda *_: pytest.fail("Python parsed findings"))
    try:
        query = {
            "page": ["1"],
            "selected": ["fixture"],
            "token": ["private"],
            "unknown": ["private"],
        }
        _, summary = reader.document(tmp_path, "/api/findings", {"page": ["0"]}, None)
        assert summary and json.loads(summary)["counts"]["high"] == 1
        tag, body = reader.document(tmp_path, "/api/findings", query, None)
        assert body and json.loads(body)["items"][0]["id"] == "fixture"
        for path, page, status in [
            ("/api/runtime", "1", 404),
            ("/api/history", "1", 404),
            ("/api/findings", "-1", 400),
        ]:
            with pytest.raises(native.DocumentError) as caught:
                reader.document(tmp_path, path, {"page": [page]}, tag)
            assert caught.value.status == status
        assert reader.document(tmp_path, "/api/findings", query, tag) == (tag, None)
        put(tmp_path, [])
        _, changed = reader.document(tmp_path, "/api/findings", query, tag)
        assert changed and json.loads(changed)["total"] == 0
        assert len(frames) == 7
    finally:
        reader.close()
