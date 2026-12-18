# ruff: noqa: INP001
"""Measure Python and matching reporter together, without a browser or network."""

from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

import psutil
from agents.usage import Usage

from strix.interface.viewer.native import _stats_pipe
from strix.report.state import ReportState
from strix.report.usage import LLMUsageLedger
from strix.report.writer import _records


def rss() -> float:
    proc = psutil.Process()
    return sum(item.memory_info().rss for item in [proc, *proc.children()]) / 2**20


def measure() -> dict[str, float]:
    warm = LLMUsageLedger()
    warm.record(
        agent_id="first",
        usage=Usage(requests=1, input_tokens=1000, output_tokens=200, total_tokens=1200),
    )
    warm.record_observed_cost(0.01)
    warm.to_record()
    stats = {"initial_mib": rss()}
    ledger = LLMUsageLedger()
    start = time.perf_counter()
    for i in range(2000):
        agent = str(i % 16)
        ledger.record(
            agent_id=agent,
            usage=Usage(requests=1, input_tokens=1000, output_tokens=200, total_tokens=1200),
        )
        ledger.record_observed_cost(0.01)
        ledger.record_provider(
            "sample",
            agent_id=agent,
            input_tokens=1000,
            cached_tokens=900,
            cost=0.01,
            cache_block_tokens=128,
        )
        assert ledger.total_cost == round((i + 1) * 0.01, 2)
    stats["ledger_ms"] = 1000 * (time.perf_counter() - start)
    stats["ledger_mib"] = rss()
    reads = []
    for _ in range(6):
        start = time.perf_counter()
        doc = ledger.to_record()
        reads.append(1000 * (time.perf_counter() - start))
        assert len(doc["request_usage_entries"]) == 2000 and doc["total_tokens"] == 2400000
        assert doc["providers"]["sample"]["requests"] == 2000
        assert doc["cost"] == 20.0
    stats["snapshot_ms"] = statistics.median(reads[1:])
    stats["snapshot_mib"] = rss()

    state = ReportState(run_name="benchmark")
    state.run_record["llm_usage"] = doc
    state.final_scan_result = "Local fixture"
    state.vulnerability_reports = [
        {
            "id": f"item-{i}",
            "title": f"Sample {i}",
            "description": "example " * 120,
            "severity": "medium",
            "timestamp": "2026-07-02 10:00:00 UTC",
        }
        for i in range(100)
    ]
    writes = []
    for _ in range(8):
        start = time.perf_counter()
        state._write_artifacts_now()
        writes.append(1000 * (time.perf_counter() - start))
    root = state.get_run_dir()
    assert json.loads((root / "run.json").read_bytes())["llm_usage"] == doc
    assert len(json.loads((root / "findings.sarif").read_bytes())["runs"][0]["results"]) == 100
    assert len(json.loads((root / "vulnerabilities.json").read_bytes())) == 100
    assert json.loads((root / "coverage.json").read_bytes())["summary"]["findings_filed"] == 100
    assert len(list((root / "vulnerabilities").glob("*.md"))) == 100
    stats["save_ms"] = statistics.median(writes[1:])
    stats["saved_mib"] = rss()
    return {key: round(value, 2) for key, value in stats.items()}


if __name__ == "__main__":
    if os.environ.get("STRIX_TELEMETRY") != "0" or not os.environ.get("STRIX_REPORT_BIN"):
        raise SystemExit("Set STRIX_TELEMETRY=0 and STRIX_REPORT_BIN to the matching executable")
    with tempfile.TemporaryDirectory() as directory:
        previous = Path.cwd()
        try:
            os.chdir(directory)
            sys.stdout.write(json.dumps(measure()) + "\n")
        finally:
            os.chdir(previous)
            _records.close()
            _stats_pipe.close()
