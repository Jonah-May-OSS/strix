# ruff: noqa: INP001
"""Generate offline workloads using the repository's existing report writer fixture."""

import json
import runpy
from pathlib import Path


sample = runpy.run_path("tests/test_report_writer.py")["_sample_report"]
out = Path("benchmarks/rust-report/target")
out.mkdir(exist_ok=True)
for count in (1, 1000, 50000):
    path = out / f"report-{count}.json"
    with path.open("w", encoding="utf-8", newline="") as stream:
        stream.write("[")
        for i in range(count):
            if i:
                stream.write(",")
            report = sample(
                id=f"vuln-{i:06d}",
                severity=("high", "medium", "critical", "low", "info")[i % 5],
                cvss=(7.2, 5.1, 9.8, 3.2, 0)[i % 5],
                remediation_steps="Review the affected component.\nVerify the correction.",
            )
            if i % 3 == 1:
                report.update(
                    title="Résumé — dependency review",
                    dependency_metadata={
                        "package_name": "example",
                        "package_ecosystem": "npm",
                        "installed_version": "1.0.0",
                        "fixed_version": "1.0.1",
                    },
                    fix_effort="trivial",
                    assumptions="Component ships in the deployed build.",
                    evidence="Local package inventory. " * 32,
                )
            json.dump(report, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("]")
    print(count, path.stat().st_size)  # noqa: T201
