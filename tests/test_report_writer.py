"""Tests for strix.report.writer artifact helpers."""

from __future__ import annotations

import json
import subprocess
import threading
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest

from strix.interface.viewer.native import _Deadline
from strix.report import writer
from strix.report.writer import (
    publish_run,
    read_run_record,
    write_run_record,
)


if TYPE_CHECKING:
    from pathlib import Path


def _sample_report(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "vuln-0001",
        "title": "SQL Injection",
        "severity": "high",
        "timestamp": "2026-07-02 10:00:00 UTC",
        "description": "User input reaches SQL query unsanitized.",
        "impact": "Database read access.",
        "target": "https://app.example.com",
        "endpoint": "/api/login",
        "method": "POST",
    }
    base.update(overrides)
    return base


def test_read_run_record_corrupt_raises(tmp_path: Path) -> None:
    record = tmp_path / "run.json"
    record.write_text("{not json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unreadable"):
        read_run_record(tmp_path)


def test_read_run_record_non_object_raises(tmp_path: Path) -> None:
    record = tmp_path / "run.json"
    record.write_text(json.dumps(["array"]), encoding="utf-8")
    with pytest.raises(TypeError, match="not an object"):
        read_run_record(tmp_path)


def test_run_record_round_trip_after_worker_restart(tmp_path: Path) -> None:
    root = tmp_path / "run-雪"
    assert read_run_record(root) == {}
    payload = {"run_id": 2**90, "usage": 1e-9, "note": '雪\n" , {}', "path": root}
    write_run_record(root, payload)
    writer._records.close()
    assert read_run_record(root) == {**payload, "path": str(root)}
    expected = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    assert (root / "run.json").read_bytes() == expected.encode()
    write_run_record(root, {"status": "completed"})
    assert read_run_record(root) == {"status": "completed"}


def test_invalid_run_record_leaves_previous_file_intact(tmp_path: Path) -> None:
    write_run_record(tmp_path, {"status": "original"})
    with pytest.raises(ValueError):
        write_run_record(tmp_path, {"cost": float("nan")})
    assert read_run_record(tmp_path) == {"status": "original"}


def test_failed_batch_leaves_saved_artifacts_intact(tmp_path: Path) -> None:
    saved: set[str] = set()
    publish_run(tmp_path, {}, [_sample_report()], saved)
    before = (tmp_path / "vulnerabilities.json").read_bytes()
    with pytest.raises(OSError):
        publish_run(tmp_path, {}, [_sample_report(id="new"), _sample_report(id="../bad")], saved)
    assert (tmp_path / "vulnerabilities.json").read_bytes() == before
    assert not (tmp_path / "vulnerabilities/new.md").exists()
    assert saved == {"vuln-0001"}


def test_native_writer_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    with pytest.raises(FileNotFoundError, match="STRIX_REPORT_BIN"):
        publish_run(tmp_path, {}, [_sample_report()], set())
    assert not list(tmp_path.iterdir())


def test_pipe_deadline_disarms_and_rearms() -> None:
    child = Mock(spec=subprocess.Popen)
    expired = threading.Event()
    child.kill.side_effect = expired.set
    timer = _Deadline(child)
    try:
        timer.arm(30)
        timer.arm(None)
        assert not expired.is_set()
        timer.arm(0)
        assert expired.wait(timeout=5)
        child.kill.assert_called_once_with()
    finally:
        timer.close()


def test_batch_publications_share_one_worker(tmp_path: Path) -> None:
    write_run_record(tmp_path, {"note": "雪"})
    child = writer._records.process
    assert child is not None
    publish_run(
        tmp_path, {"note": "雪"}, [_sample_report()], set(), executive="Line 1\nLine 2\ttext"
    )
    assert read_run_record(tmp_path) == {"note": "雪"}
    assert writer._records.process is child


def test_invalid_coverage_does_not_lose_required_files(tmp_path: Path) -> None:
    warnings = publish_run(
        tmp_path,
        {"run_name": "sample"},
        [_sample_report()],
        set(),
        coverage={"entries": [float("nan")]},
    )
    assert warnings == ["coverage.json"]
    assert read_run_record(tmp_path) == {"run_name": "sample"}
    assert (tmp_path / "findings.sarif").is_file()
    assert (tmp_path / "vulnerabilities.json").is_file()
