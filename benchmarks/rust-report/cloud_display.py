# ruff: noqa: INP001
"""Time local table rendering without a network or cloud credentials."""

from __future__ import annotations

import io
import json
import os
import statistics
import sys
import time

import psutil
from rich.console import Console

from strix.interface.cloud import render


def measure() -> dict[str, float]:
    sample = {
        "items": [
            {
                "title": "Local sample",
                "id": str(i),
                "method": "get",
                "endpoint": "/example",
                "severity": "low",
            }
            for i in range(30)
        ],
        "pagination": {"page": 1, "total_pages": 2, "total": 60},
    }

    def display() -> float:
        stream = io.StringIO()
        console = Console(file=stream, width=120, color_system=None, force_terminal=False)
        start = time.perf_counter()
        render.emit(console, sample, as_json=False, view="GET /vulnerabilities")
        elapsed = time.perf_counter() - start
        assert "Local sample" in stream.getvalue()
        assert "Page 1/2" in stream.getvalue()
        return 1000 * elapsed

    first = display()
    repeated = statistics.median(display() for _ in range(10))
    host = psutil.Process()
    memory = sum(proc.memory_info().rss for proc in [host, *host.children()]) / 2**20
    return {
        "first_ms": round(first, 2),
        "repeat_ms": round(repeated, 2),
        "combined_mib": round(memory, 2),
    }


if __name__ == "__main__":
    if os.environ.get("STRIX_TELEMETRY") != "0":
        raise SystemExit("Set STRIX_TELEMETRY=0")
    sys.stdout.write(json.dumps(measure()) + "\n")
