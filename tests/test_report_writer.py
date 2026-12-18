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


def test_snapshot_reads_both_documents_in_one_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = {"large": 10**35 + 1, "scan_results": {"executive_summary": "Summary"}}
    write_run_record(tmp_path, record)
    (tmp_path / "vulnerabilities.json").write_text("[]", encoding="utf8")
    exchange = Mock(wraps=writer._records.exchange)
    monkeypatch.setattr(writer._records, "exchange", exchange)
    result, usage = writer.restore_report(tmp_path)
    assert usage == b"{}"
    assert result["record"] == record
    assert "Summary" in result["markdown"]
    assert result["findings"] == []
    exchange.assert_called_once()
    assert exchange.call_args.args[1].startswith(b"snapshot\t")


def test_restore_forwards_saved_counters_to_the_native_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report import usage  # noqa: PLC0415
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    stats = Mock(wraps=usage.terminal_stats)
    monkeypatch.setattr(usage, "terminal_stats", stats)
    raw = b'{"cost":1.2300e-1,"extra":"unused"}'
    (tmp_path / "run.json").write_bytes(
        b'{"start_time":"then","end_time":false,"llm_usage":' + raw + b"}"
    )
    state.hydrate_from_run_dir()
    stats.assert_called_once()
    assert stats.call_args.args[1].endswith(b"\t" + raw)
    assert state.start_time == "then"
    assert state.end_time is None
    assert state.run_record["llm_usage"]["cost"] == pytest.approx(0.123)
    assert "extra" not in state.run_record["llm_usage"]


def test_bad_findings_leave_in_memory_record_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    original = state.run_record.copy()
    write_run_record(
        tmp_path, {"status": "completed", "scan_results": {"executive_summary": "Partial"}}
    )
    (tmp_path / "vulnerabilities.json").write_text("[", encoding="utf8")
    with pytest.raises(RuntimeError, match=r"vulnerabilities\.json"):
        state.hydrate_from_run_dir()
    assert state.run_record == original
    assert state.final_scan_result is None


def test_accounting_failure_does_not_partially_restore_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    original = state.run_record.copy()
    write_run_record(
        tmp_path, {"status": "completed", "start_time": "earlier", "llm_usage": {"cost": 10}}
    )
    monkeypatch.setattr("strix.report.usage.terminal_stats", Mock(side_effect=OSError))
    with pytest.raises(OSError):
        state.hydrate_from_run_dir()
    assert state.run_record == original
    assert state.start_time == original["start_time"]


def test_withdrawal_rechecks_the_index_after_callback_and_worker_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    monkeypatch.setattr(state, "_coverage_snapshot", lambda: None)
    report = _sample_report()
    state.vulnerability_reports = [report]
    state.save_run_data()
    markdown = tmp_path / "vulnerabilities" / "vuln-0001.md"
    original = markdown.read_bytes()
    index = tmp_path / "vulnerabilities.json"

    def republish(_entry: dict[str, Any]) -> None:
        assert json.loads(index.read_bytes()) == []
        assert markdown.read_bytes() == original
        writer._records.close()
        index.write_text(json.dumps([report]), encoding="utf-8")

    state.vulnerability_deleted_callback = republish
    assert state.delete_vulnerability_report("vuln-0001", delete_reason="duplicate") == report
    assert markdown.read_bytes() == original
    assert "could not remove withdrawn report Markdown" in caplog.text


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
    publish_run(tmp_path, {}, [_sample_report()])
    before = (tmp_path / "vulnerabilities.json").read_bytes()
    with pytest.raises(OSError):
        publish_run(tmp_path, {}, [_sample_report(id="new"), _sample_report(id="../bad")])
    assert (tmp_path / "vulnerabilities.json").read_bytes() == before
    assert not (tmp_path / "vulnerabilities/new.md").exists()


def test_metadata_only_save_repairs_markdown_after_worker_restart(tmp_path: Path) -> None:
    report = _sample_report()
    publish_run(tmp_path, {}, [report])
    page = tmp_path / "vulnerabilities/vuln-0001.md"
    original = page.read_bytes()
    page.unlink()
    writer._records.close()
    publish_run(tmp_path, {"status": "completed"}, [report])
    assert page.read_bytes() == original
    report["title"] = "Revised title"
    publish_run(tmp_path, {}, [report])
    assert page.read_text(encoding="utf8").startswith("# Revised title")


def test_native_writer_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    with pytest.raises(FileNotFoundError, match="STRIX_REPORT_BIN"):
        publish_run(tmp_path, {}, [_sample_report()])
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
    publish_run(tmp_path, {"note": "雪"}, [_sample_report()], executive="Line 1\nLine 2\ttext")
    assert read_run_record(tmp_path) == {"note": "雪"}
    assert writer._records.process is child


def test_invalid_coverage_does_not_lose_required_files(tmp_path: Path) -> None:
    warnings = publish_run(
        tmp_path,
        {"run_name": "sample"},
        [_sample_report()],
        coverage={"entries": [float("nan")]},
    )
    assert warnings == ["coverage.json"]
    assert read_run_record(tmp_path) == {"run_name": "sample"}
    assert (tmp_path / "findings.sarif").is_file()
    assert (tmp_path / "vulnerabilities.json").is_file()


def test_run_metadata_restarts_without_serializing_private_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    monkeypatch.setattr(state, "_coverage_snapshot", lambda: None)
    state.run_record.update(status="completed", end_time="before", scan_results={"old": True})
    state._sarif_repo_ctx_ready = True
    state._sarif_repo_ctx = {"old": True}
    state.set_scan_config({"skills": ("a", "b"), "non_interactive": 1, "secret": "private"})
    assert state.run_record["status"] == "running"
    assert state.run_record["end_time"] is None
    assert state.run_record["skills"] == ["a", "b"]
    assert state.run_record["non_interactive"] is True
    assert state.run_record["diff_scope"] == {"active": False}
    assert "scan_results" not in state.run_record
    assert state._sarif_repo_ctx is None and not state._sarif_repo_ctx_ready

    exchange = Mock(wraps=writer._records.exchange)
    monkeypatch.setattr(writer._records, "exchange", exchange)
    row = {"name": "local", "tool_count": 3, "dead": False, "auth": "private"}
    state.record_mcp_connections(["local"])
    state.record_mcp_connection_status([row])
    row["dead"] = True
    assert state.run_record["mcp_connection_status"][0]["dead"] is False
    assert all(b"private" not in call.args[1] for call in exchange.call_args_list)
    restored = read_run_record(tmp_path)
    assert restored["mcp_connections"] == ["local"]
    assert restored["mcp_connection_status"] == [{"name": "local", "tool_count": 3, "dead": False}]
    assert "private" not in (tmp_path / "run.json").read_text(encoding="utf-8")

    save = Mock(wraps=state.save_run_data)
    monkeypatch.setattr(state, "save_run_data", save)
    state.record_mcp_connections(["local"])
    state.record_mcp_connection_status([{**row, "dead": False, "auth": "different"}])
    save.assert_not_called()
    state.record_mcp_connection_status([row])
    save.assert_called_once_with()
    assert read_run_record(tmp_path)["mcp_connection_status"][0]["dead"] is True


def test_legacy_rosters_are_filtered_in_all_saved_views(tmp_path: Path) -> None:
    from strix.interface.viewer.native import saved_data  # noqa: PLC0415

    legacy = {
        "status": "completed",
        "mcp_connections": ["local", {"token": "private"}],
        "mcp_connection_status": [
            {"name": "local", "url": "private", "config": {"key": "private"}}
        ],
    }
    file = tmp_path / "run.json"
    file.write_text(json.dumps(legacy), encoding="utf-8")
    for view in ("run", "viewer", "display"):
        data = saved_data(tmp_path, view)
        assert b"private" not in data
        assert json.loads(data)["mcp_connections"] == ["local"]
    assert "private" not in repr(writer.restore_report(tmp_path))
    assert json.loads(file.read_bytes()) == legacy


def test_publication_filters_direct_record_input_without_mutating_it(tmp_path: Path) -> None:
    source = {
        "mcp_connections": ["example", {"key": "private"}],
        "mcp_connection_status": [
            {"name": "example", "tool_count": 2, "dead": False, "config": "private"}
        ],
        "large": 10**38 + 19,
    }
    assert publish_run(tmp_path, source, []) == []
    assert "private" in repr(source)
    raw = (tmp_path / "run.json").read_bytes()
    assert b"private" not in raw
    assert json.loads(raw) == {
        "mcp_connections": ["example"],
        "mcp_connection_status": [{"name": "example", "tool_count": 2, "dead": False}],
        "large": source["large"],
    }


def test_creation_allocates_once_and_keeps_prior_text_out_of_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    monkeypatch.setattr(state, "_coverage_snapshot", lambda: None)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    history = [{"id": "VULN-0019", "reason": "previous-only", "number": 2**87 + 1}]
    state.run_record["deleted_vulnerability_reports"] = history
    state.vulnerability_reports = [_sample_report(id="vuln-0009")]
    exchange = Mock(wraps=writer._records.exchange)
    monkeypatch.setattr(writer._records, "exchange", exchange)
    assert state.add_vulnerability_report(title="New", severity="low") == "vuln-0020"
    requests = [
        call.args[1] for call in exchange.call_args_list if call.args[1].startswith(b"finding-")
    ]
    assert len(requests) == 1
    assert requests[0].startswith(b"finding-create\t")
    assert b"previous-only" not in requests[0]
    assert read_run_record(tmp_path)["deleted_vulnerability_reports"] == history
    assert (tmp_path / "vulnerabilities" / "vuln-0020.md").is_file()


def test_withdrawal_rollback_restores_original_history_and_retry_preserves_precision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from strix.report.state import ReportState  # noqa: PLC0415

    state = ReportState()
    monkeypatch.setattr(state, "get_run_dir", lambda: tmp_path)
    monkeypatch.setattr(state, "_coverage_snapshot", lambda: None)
    prior = {"id": "vuln-0002", "number": 2**95 + 1}
    history = [None, prior, "legacy"]
    key = "deleted_vulnerability_reports"
    state.run_record[key] = history
    state.vulnerability_reports = [_sample_report()]
    state.save_run_data()
    state.vulnerability_deleted_callback = Mock(side_effect=RuntimeError("refused"))
    with pytest.raises(RuntimeError, match="refused"):
        state.delete_vulnerability_report("vuln-0001", delete_reason="duplicate")
    assert state.run_record[key] is history
    assert read_run_record(tmp_path)[key] == history
    writer._records.close()
    state.vulnerability_deleted_callback = None
    state.delete_vulnerability_report("vuln-0001", delete_reason="duplicate")
    old, new = read_run_record(tmp_path)[key]
    assert old == prior
    assert new["id"] == "vuln-0001"
    assert json.loads((tmp_path / "vulnerabilities.json").read_bytes()) == []
    assert "vuln-0001" not in (tmp_path / "vulnerabilities.csv").read_text(encoding="utf-8")
    writer._records.close()
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    resumed = ReportState()
    monkeypatch.setattr(resumed, "get_run_dir", lambda: tmp_path)
    monkeypatch.setattr(resumed, "_coverage_snapshot", lambda: None)
    resumed.hydrate_from_run_dir()
    assert resumed.add_vulnerability_report(title="New", severity="low") == "vuln-0003"
    assert [r["id"] for r in resumed.vulnerability_reports] == ["vuln-0003"]
