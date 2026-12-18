"""Regression tests for telemetry emitted by resumed runs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest
from agents.usage import Usage

from strix.report.state import ReportState
from strix.telemetry import posthog, scarf


if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize("telemetry", [posthog, scarf])
@pytest.mark.parametrize("resume", [False, True])
def test_scan_ended_forwards_process_accounting(
    telemetry: Any, resume: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="example")
    if resume:
        prior = Usage(requests=10, input_tokens=1000, output_tokens=200, total_tokens=1200)
        state.record_sdk_usage(agent_id="agent", usage=prior, model="unknown")
        state.record_observed_llm_cost(1.25)
        state.end_time = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        state.run_record["end_time"] = state.end_time
        state.save_run_data()
        state = ReportState(run_name="example")
        state.hydrate_from_run_dir()

    usage = Usage(requests=3, input_tokens=300, output_tokens=50, total_tokens=350)
    state.record_sdk_usage(agent_id="agent", usage=usage, model="unknown")
    state.record_observed_llm_cost(0.75)
    sent = Mock(return_value=True)
    monkeypatch.setattr(telemetry, "_send", sent)
    monkeypatch.setattr("strix.telemetry.events._enabled", lambda: True)
    telemetry.end(state)
    sent.assert_called_once()
    event, props = sent.call_args.args
    assert event == "scan_ended"
    assert props["usage"] == state.get_process_accounting()["usage"]
    assert props["usage"]["requests"] == 3
    assert props["usage"]["cost"] == pytest.approx(0.75)
    assert 0 <= props["duration_seconds"] <= 2
