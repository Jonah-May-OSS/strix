# ruff: noqa: INP001
"""Measure authenticated viewer data reads, including the Rust pipe, before HTTP delivery."""

import json
import os
import runpy
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

from strix.interface.viewer.native import ReportReader


ROOT = Path("benchmarks/rust-report/target")
Baseline = runpy.run_path(str(ROOT / "baseline/strix/interface/viewer/findings.py"))["Findings"]
NATIVE = (ROOT / "report-bench").resolve()


def measure(root: Path, native: bool) -> tuple[list[float], str]:
    os.environ["STRIX_REPORT_BIN"] = str(NATIVE) if native else "disabled"
    cache = ReportReader() if native else Baseline()
    times = []
    results = []
    try:
        for number, selected in [(1, None), (2, None), (999, "vuln-049999")]:
            start = time.perf_counter()
            _, data = cache.page(root, number, selected, None)
            times.append((time.perf_counter() - start) * 1000)
            results.append(json.loads(data) if isinstance(data, bytes) else data)
    finally:
        if isinstance(cache, ReportReader):
            cache.close()
    return times, json.dumps(results, sort_keys=True)


if __name__ == "__main__":
    if not NATIVE.is_file():
        raise SystemExit("Copy the built strix-report to target/report-bench first")
    with tempfile.TemporaryDirectory() as d:
        directory = Path(d)
        shutil.copyfile(ROOT / "report-50000.json", directory / "vulnerabilities.json")
        samples: dict[bool, list[list[float]]] = {True: [], False: []}
        reference = measure(directory, native=False)[1]
        for i in range(5):
            for enabled in (bool(i % 2), not bool(i % 2)):
                sample, result = measure(directory, enabled)
                if result != reference:
                    raise RuntimeError("Viewer payloads differ")
                samples[enabled].append(sample)
        sys.stdout.write("runtime,first_page_ms,next_page_ms,detail_ms\n")
        for enabled, values in samples.items():
            label = "native" if enabled else "python"
            columns = [statistics.median(c) for c in zip(*values, strict=True)]
            sys.stdout.write(label + "".join(f",{value:.3f}" for value in columns) + "\n")
