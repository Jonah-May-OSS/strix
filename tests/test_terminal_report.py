"""Contract tests for rendering supplied records in the CLI."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from strix.interface import utils
from strix.interface.viewer import native as reporter
from strix.report.writer import reporter_path


def test_status_snapshots_do_not_share_mutable_text(monkeypatch: pytest.MonkeyPatch) -> None:
    details = {"cached_tokens": 88, "metadata": "private metadata"}
    usage = {
        "requests": 1,
        "input_tokens": 1234,
        "output_tokens": 100,
        "input_tokens_details": [details],
    }
    state = SimpleNamespace(
        run_record={"auth_mode": "metered", "llm_usage": usage},
        vulnerability_reports=[{"severity": "high", "title": "private title"}],
    )
    settings = SimpleNamespace(llm=SimpleNamespace(model="sample", effort_models=[]))
    monkeypatch.setattr("strix.config.load_settings", lambda: settings)
    native = Mock(wraps=reporter.terminal_stats)
    monkeypatch.setattr(reporter, "terminal_stats", native)
    first = utils.build_live_stats_text(state)
    first.append("modified")
    details["metadata"] = "changed metadata"
    second = utils.build_live_stats_text(state)
    assert native.call_count == 1
    assert "modified" not in second.plain
    assert "Input Tokens 1.2K" in second.plain
    assert "Cached Tokens 88" in second.plain
    payload = json.loads(native.call_args.args[1])
    assert "private title" not in str(payload)
    assert payload["usage"]["input_tokens_details"] == {"cached_tokens": 88}
    usage["input_tokens"] = 2000
    assert "Input Tokens 2.0K" in utils.build_live_stats_text(state).plain
    assert "Total: 1" in utils.build_final_stats_text(state).plain
    assert native.call_count == 3


def test_statistics_worker_reuses_restarts_and_closes() -> None:
    binary = reporter_path()
    pipe = reporter._stats_pipe
    request = b'{"kind":"final","severities":[]}'
    try:
        first = reporter.terminal_stats(binary, request)
        child = pipe.process
        assert child is not None
        assert reporter.terminal_stats(binary, request) == first
        assert pipe.process is child
        child.kill()
        child.wait(timeout=5)
        assert reporter.terminal_stats(binary, request) == first
        replacement = pipe.process
        assert replacement is not None and replacement is not child
    finally:
        pipe.close()
    assert replacement.poll() is not None
    assert pipe.process is None


def test_startup_and_statistics_share_one_usage_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    state = SimpleNamespace(
        run_record={"auth_mode": "metered"},
        get_total_llm_usage=Mock(side_effect=[{"requests": 0}, {"requests": 1}]),
        vulnerability_reports=[],
    )
    settings = SimpleNamespace(llm=SimpleNamespace(model="sample", effort_models=[]))
    monkeypatch.setattr("strix.config.load_settings", lambda: settings)
    assert utils.build_live_stats_text(state, startup_phase="Starting").plain.startswith(
        "Starting...\n\nModel "
    )
    assert "Starting..." not in utils.build_live_stats_text(state, startup_phase="Starting").plain
    assert state.get_total_llm_usage.call_count == 2
