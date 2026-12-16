from __future__ import annotations

import json
from http.client import HTTPConnection
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import pytest

from strix.interface.viewer import auth, findings, server


if TYPE_CHECKING:
    from pathlib import Path


def put(directory: Path, rows: list[dict[str, Any]]) -> None:
    tmp = directory / "new.json"
    tmp.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(directory / "vulnerabilities.json")


def test_summary_and_sorted_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = findings.Findings()
    put(
        tmp_path,
        [{"title": "naïve", "severity": "info", "evidence": "private"}]
        + [{"id": str(i), "severity": " HIGH ", "title": f"例 {i}"} for i in range(50)]
        + [{"id": "last", "severity": "critical", "description": "large" * 40000}],
    )
    tag, summary = cache.page(tmp_path, 0, None, None)
    assert summary and summary["total"] == 52 and summary["items"] == []
    assert summary["counts"] == {"critical": 1, "high": 50, "medium": 0, "low": 1}
    assert cache.counts(tmp_path) == summary["counts"]
    with monkeypatch.context() as patch:
        patch.setattr(
            findings.ReportPages, "read", lambda *_: pytest.fail("reindexed unchanged file")
        )
        assert cache.page(tmp_path, 0, None, tag) == (tag, None)
    page_tag, page = cache.page(tmp_path, 1, None, tag)
    assert page and len(page["items"]) == 50 and page_tag != tag
    assert page["items"][0]["id"] == "last"
    assert page["items"][-1]["title"] == "例 48"
    assert "description" not in page["items"][0]
    _, end = cache.page(tmp_path, 9999, "vuln-1", page_tag)
    assert end and end["page"] == 2
    assert [row["id"] for row in end["items"]] == ["49", "vuln-1"]
    assert "evidence" not in end["items"][1]
    assert end["detail"]["evidence"] == "private"


def test_replacement_removal_and_selection(tmp_path: Path) -> None:
    cache = findings.Findings()
    tag, empty = cache.page(tmp_path, 1, None, None)
    assert empty and empty["total"] == 0
    put(tmp_path, [{"id": "a", "title": "before"}])
    tag, one = cache.page(tmp_path, 1, "a", tag)
    assert one and one["total"] == 1
    put(tmp_path, [{"id": "a", "title": "change"}])
    tag, changed = cache.page(tmp_path, 1, "a", tag)
    assert changed and changed["detail"]["title"] == "change"
    put(tmp_path, [{"id": "a", "title": "change"}] + [{"severity": "high"}] * 51)
    tag, moved = cache.page(tmp_path, 1, "a", tag)
    assert moved and moved["detail"]["id"] == "a"
    assert all(item["id"] != "a" for item in moved["items"])
    (tmp_path / "vulnerabilities.json").unlink()
    _, removed = cache.page(tmp_path, 2, "a", tag)
    assert removed and removed["page"] == 1 and removed["detail"] is None


@pytest.mark.parametrize("bad", ["", "{}", "[{},]", "[1]", "[{}", "[{}{}]", "[] trailing"])
def test_invalid_files_recover(tmp_path: Path, bad: str) -> None:
    cache = findings.Findings()
    (tmp_path / "vulnerabilities.json").write_text(bad, encoding="utf-8")
    with pytest.raises(ValueError):
        cache.page(tmp_path, 1, None, None)
    put(tmp_path, [])
    assert cache.counts(tmp_path)["low"] == 0


@pytest.mark.parametrize("padding", [0, 131068, 131072, 262144])
def test_boundaries_and_bom(tmp_path: Path, padding: int) -> None:
    text = " " * padding + ' [ {"title":"🌎 } 例","id":"a"},\r\n {"id":"b","title":"two"} ] '
    (tmp_path / "vulnerabilities.json").write_bytes(text.encode("utf-8-sig"))
    _, page = findings.Findings().page(tmp_path, 1, "b", None)
    assert page and page["items"][0]["title"] == "🌎 } 例"
    assert page["detail"]["title"] == "two"


def test_etags_follow_access_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("current", "old"):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "run.json").write_text('{"status":"completed","end_time":"today"}')
        put(directory, [{"id": name}])
    run = tmp_path / "current"
    verified = True
    monkeypatch.setattr(auth, "is_verified", lambda: verified)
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
        history = "/api/findings?run=old&page=1"
        status, tag, body = get(history, cookie)
        assert status == 200 and json.loads(body)["items"][0]["id"] == "old"
        verified = False
        assert get(history, cookie, tag)[0] == 401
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
