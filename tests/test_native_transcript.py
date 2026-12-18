"""Compare viewer and terminal snapshots against the same saved data."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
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


@pytest.mark.skipif(
    not os.getenv("STRIX_REPORT_BIN"),
    reason="requires Rust reporter",
)
def test_native_transcript_with_open_wal(tmp_path: Path) -> None:
    state = tmp_path / ".state"
    state.mkdir()
    (tmp_path / "run.json").write_text(
        json.dumps({"user_instruction": " Start ", "start_time": "today"})
    )
    (state / "agents.json").write_text(
        json.dumps(
            {
                "statuses": {"z": "running", "a": "completed"},
                "names": {"z": "Root"},
                "parent_of": {"a": "z"},
                "errors": {"a": "Example"},
            }
        )
    )
    rows = [
        ("z", {"role": "user", "content": "internal"}),
        ("z", {"role": "user", "content": "[NOTICE] Turn budget: 1"}),
        ("z", {"role": "user", "content": ["hello", {"text": " world"}]}),
        ("unknown", {"role": "assistant", "content": "ignored"}),
        (
            "z",
            {
                "type": "function_call",
                "name": "call_mcp",
                "arguments": '{"connection":"demo","tool":"lookup"}',
                "call_id": "1",
            },
        ),
        ("a", {"type": "function_call", "name": "example", "arguments": {}, "call_id": "1"}),
        ("a", {"role": "assistant", "content": "reply"}),
        ("z", {"type": "function_call_output", "call_id": "1", "output": '{"success":false}'}),
        (
            "a",
            {
                "type": "function_call_output",
                "call_id": "1",
                "output": [{"type": "input_image", "image_url": "data:image/png;base64,AA=="}],
            },
        ),
        ("z", {"type": "function_call_output", "call_id": "orphan", "output": "text"}),
    ]
    conn = sqlite3.connect(state / "agents.db")
    try:
        conn.execute("pragma journal_mode=wal")
        conn.execute(
            "create table agent_messages(id integer primary key, session_id text, "
            "message_data text, created_at text)"
        )
        conn.executemany(
            "insert into agent_messages(session_id,message_data,created_at) "
            "values(?,?,'2026-12-03T05:06:07.12-05:00')",
            [(a, json.dumps(r)) for a, r in rows] + [("z", "invalid")],
        )
        conn.commit()
        _, body = native.ReportReader().snapshot(tmp_path, "transcript", None)
        assert body
        actual = json.loads(body)
        assert actual["approval_history"] == []
        assert [a["id"] for a in actual["agents"]] == ["z", "a"]
        events = actual["events"]
        assert [e["id"] for e in events] == [
            "chat_1",
            "chat_2",
            "tool_3",
            "tool_4",
            "chat_5",
            "tool_6",
        ]
        assert events[0]["data"]["content"] == "Start"
        assert events[1]["data"]["content"] == "hello world"
        assert events[1]["timestamp"] == "2026-12-03T10:06:07.120000+00:00"
        assert events[2]["data"]["mcp_connection"] == "demo"
        assert events[2]["data"]["status"] == "failed"
        assert events[3]["data"]["result"]["type"] == "image"
        assert events[5]["data"]["result"] == "text"
        view = TuiLiveView()
        view.hydrate_from_run_dir(tmp_path)
        expected = {"agents": list(view.agents.values()), "events": view.events}
        for data in (actual, expected):
            for agent in data["agents"]:
                del agent["created_at"], agent["updated_at"]
        assert actual["agents"] == expected["agents"]
        assert actual["events"] == expected["events"]
    finally:
        conn.close()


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
