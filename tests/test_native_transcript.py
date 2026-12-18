"""Compare viewer and terminal snapshots against the same saved data."""

from __future__ import annotations

import hashlib
import json
import sys
from http.client import HTTPConnection
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import pytest

from strix.interface.tui import approval_history
from strix.interface.tui.live_view import TuiLiveView
from strix.interface.viewer import native, server


if TYPE_CHECKING:
    from pathlib import Path


def test_requires_trusted_absolute_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TRANSCRIPT_BIN", "local")
    (tmp_path / "local").touch()
    with pytest.raises(OSError):
        native.ReportReader().snapshot(tmp_path, "transcript", None)


def test_failed_reader_returns_no_payload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    broken = tmp_path / "broken"
    broken.write_bytes(b"not an executable")
    monkeypatch.setenv("STRIX_TRANSCRIPT_BIN", str(broken))
    with pytest.raises(OSError):
        native.ReportReader().snapshot(tmp_path, "transcript", None)


def test_native_response(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_TRANSCRIPT_BIN", sys.executable)
    monkeypatch.setattr(approval_history, "HISTORY_DIR", tmp_path / "private")
    approval_history.record_approval_history(tmp_path, "demo", "Reviewed")
    monkeypatch.setattr(
        approval_history, "run_native", lambda _: b'{"agents":[],"events":[{"id":"demo"}]}'
    )
    httpd, url, token = server.serve(tmp_path, open_browser=False)
    conn = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=5)
    try:
        conn.request("GET", f"/?token={token}")
        res = conn.getresponse()
        cookie = (res.getheader("Set-Cookie") or "").split(";")[0]
        res.read()
        conn.request("GET", "/api/transcript", headers={"Cookie": cookie})
        res = conn.getresponse()
        body = json.loads(res.read())
        assert body["events"] == [{"id": "demo"}]
        assert body["approval_history"][0]["content"] == "Reviewed"
        tag = res.getheader("ETag")
        assert tag
        conn.request("GET", "/api/transcript", headers={"Cookie": cookie, "If-None-Match": tag})
        cached = conn.getresponse()
        assert cached.status == 304
        assert cached.read() == b""
        approval_history.record_approval_history(tmp_path, "demo", "Updated")
        conn.request("GET", "/api/transcript", headers={"Cookie": cookie, "If-None-Match": tag})
        changed = conn.getresponse()
        assert changed.status == 200
        assert json.loads(changed.read())["approval_history"][-1]["content"] == "Updated"
    finally:
        conn.close()
        httpd.shutdown()
        httpd.server_close()


def test_viewer_and_terminal_load_the_same_saved_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approval_history, "HISTORY_DIR", tmp_path / "private")
    state = tmp_path / ".state"
    state.mkdir()
    (tmp_path / "run.json").write_text('{"user_instruction":"Start","start_time":"today"}')
    (state / "agents.json").write_text('{"statuses":{"z":"running"},"names":{"z":"Root"}}')
    reader = native.ReportReader()
    try:
        _, body = reader.snapshot(tmp_path, "transcript", None)
    finally:
        reader.close()
    assert body
    snapshot = json.loads(body)
    assert snapshot["approval_history"] == []
    view = TuiLiveView()
    view.hydrate_from_run_dir(tmp_path)
    assert snapshot["events"] == view.events
    assert snapshot["events"][0]["data"]["content"] == "Start"
    assert [agent["id"] for agent in snapshot["agents"]] == list(view.agents)


def test_private_history_reads_legacy_log_after_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(approval_history, "HISTORY_DIR", root)
    run = tmp_path / "run-雪"
    key = hashlib.sha256(str(run.resolve()).encode()).hexdigest()[:32]
    path = root / f"{key}.jsonl"
    old = {"agent_id": "original", "content": "雪", "timestamp": "2026-01-01T00:00:00+00:00"}
    path.write_text(json.dumps(old) + "\n", encoding="utf-8")
    path.chmod(0o600)
    approval_history.record_approval_history(run, "second", "Reviewed")
    approval_history._history.close()
    rows = json.loads(approval_history.history_json(run))
    assert rows[0] == old
    assert rows[1]["agent_id"] == "second"
    assert not run.exists()


def test_status_requires_readable_running_record(tmp_path: Path) -> None:
    reader = native.ReportReader()
    record = tmp_path / "run.json"
    try:
        assert not reader.running(tmp_path)
        for value in ("{", "{}", '{"status":"failed"}', '{"status":"completed"}'):
            record.write_text(value)
            assert not reader.running(tmp_path)
        record.write_text('{"status":"running"}')
        assert reader.running(tmp_path)
    finally:
        reader.close()
