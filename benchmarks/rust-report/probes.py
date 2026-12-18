# ruff: noqa: INP001, PLC0415
"""Time SDK and Rich calls inside the Python interpreter for the native driver."""

from __future__ import annotations

import io
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import psutil


def resident_bytes() -> int:
    proc = psutil.Process()
    return sum(item.memory_info().rss for item in [proc, *proc.children()])


def display() -> dict[str, Any]:
    from rich.console import Console

    from strix.interface.cloud import render

    sample = json.load(sys.stdin)
    timings = []
    for _ in range(11):
        stream = io.StringIO()
        console = Console(file=stream, width=120, color_system=None, force_terminal=False)
        start = time.perf_counter_ns()
        render.emit(console, sample, as_json=False, view="GET /vulnerabilities")
        timings.append(time.perf_counter_ns() - start)
        if "Local sample" not in stream.getvalue() or "Page 1/2" not in stream.getvalue():
            raise ValueError("Incomplete table or pagination")
    return {"times": timings, "rss": resident_bytes()}


def reload_report(doc: dict[str, Any], findings: list[dict[str, Any]]) -> list[int]:
    from strix.report.state import ReportState

    reloads = []
    resumed = ReportState(run_name="benchmark")
    for _ in range(6):
        start = time.perf_counter_ns()
        resumed.hydrate_from_run_dir()
        reloads.append(time.perf_counter_ns() - start)
        if (
            resumed.run_record["llm_usage"] != doc
            or resumed.get_process_llm_usage()["requests"]
            or resumed.vulnerability_reports != findings
        ):
            raise ValueError("Incomplete report restoration")
    return reloads


def restore_ledger(doc: dict[str, Any]) -> tuple[list[int], int, int]:
    from strix.report.usage import LLMUsageLedger

    restored = LLMUsageLedger()
    restores = []
    for _ in range(6):
        start = time.perf_counter_ns()
        current = restored.hydrate(doc)
        if current is None:  # Earlier adapters needed a second read.
            current = restored.to_record()
        restores.append(time.perf_counter_ns() - start)
        if current != doc or restored.process_totals()["usage"]["requests"]:
            raise ValueError("Wrong restored usage or process baseline")
        del current
    return restores, sum(map(len, restored._journal)), resident_bytes()


def accounting() -> dict[str, Any]:
    from agents.usage import Usage

    from strix.report.pricing import StreamReceipts
    from strix.report.state import ReportState
    from strix.report.usage import LLMUsageLedger

    def usage() -> Usage:
        return Usage(requests=1, input_tokens=1000, output_tokens=200, total_tokens=1200)

    receipts = StreamReceipts()
    fields = {"prompt_tokens": 1000, "prompt_tokens_details": {"cached_tokens": 900}, "cost": 0.01}
    warm = LLMUsageLedger()
    warm.record(agent_id="first", usage=usage())
    warm.record_observed_cost(0.01)
    warm.to_record()
    memory = [resident_bytes()]
    ledger = LLMUsageLedger()
    start = time.perf_counter_ns()
    for i in range(2000):
        agent = str(i % 16)
        ledger.record(agent_id=agent, usage=usage())
        ledger.record_observed_cost(0.01)
        ledger.record_provider(receipts.remember(None, fields, "sample", agent_id=agent, block=128))
        if ledger.total_cost != round((i + 1) * 0.01, 2):
            raise ValueError("Wrong running cost")
    elapsed = time.perf_counter_ns() - start
    memory.append(resident_bytes())
    reads = []
    for _ in range(6):
        start = time.perf_counter_ns()
        doc = ledger.to_record()
        reads.append(time.perf_counter_ns() - start)
        if (
            len(doc["request_usage_entries"]),
            doc["total_tokens"],
            doc["providers"]["sample"]["requests"],
            doc["cost"],
        ) != (2000, 2400000, 2000, 20.0):
            raise ValueError("Wrong usage snapshot")
    memory.append(resident_bytes())
    # A direct invocation must never reuse an existing project run.
    Path("strix_runs").mkdir()
    state = ReportState(run_name="benchmark")
    state._llm_usage = ledger
    state.run_record["scan_results"] = {"executive_summary": "Local fixture"}
    state.vulnerability_reports = json.load(sys.stdin)
    writes = []
    for _ in range(8):
        start = time.perf_counter_ns()
        state._write_artifacts_now()
        writes.append(time.perf_counter_ns() - start)
    if json.loads((state.get_run_dir() / "run.json").read_bytes())["llm_usage"] != doc:
        raise ValueError("Saved usage differs from the SDK snapshot")
    memory.append(resident_bytes())
    restores, journal, restored_rss = restore_ledger(doc)
    memory.append(restored_rss)
    reloads = reload_report(doc, state.vulnerability_reports)
    memory.append(resident_bytes())
    return {
        "reloads": reloads,
        "ledger": elapsed,
        "reads": reads,
        "writes": writes,
        "rss": memory,
        "restores": restores,
        "journal": journal,
        "active_journal": sum(map(len, ledger._journal)),
    }


if __name__ == "__main__":
    if os.getenv("STRIX_TELEMETRY") != "0" or not os.getenv("STRIX_REPORT_BIN"):
        raise SystemExit("Use the Rust benchmark driver")
    sys.stdout.write(json.dumps({"display": display, "accounting": accounting}[sys.argv[1]]()))
