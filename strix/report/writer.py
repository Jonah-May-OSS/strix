"""Bridge application records to the Rust artifact writer."""

from __future__ import annotations

import atexit
import json
import subprocess
from pathlib import Path
from typing import Any

from strix.core.paths import run_record_path
from strix.interface.viewer.native import _ReportPipe, executable


_records = _ReportPipe("run-records")
atexit.register(_records.close)


def _exchange(operation: str, *values: object) -> Any:
    fields = (
        json.dumps(v, ensure_ascii=False, allow_nan=False, default=str, separators=(",", ":"))
        for v in values
    )
    request = b"\t".join((operation.encode(), *(field.encode() for field in fields)))
    try:
        timeout = 30 if operation in {"read", "write", "csv"} else 120
        response = _records.exchange(Path(reporter_path()), request, timeout=timeout)
        status, payload = response.split(b"\t", 1)
        value = json.loads(payload)
    except ValueError as exc:
        raise OSError("Invalid run record worker response") from exc
    if status != b"ok" and operation not in {"read", "write", "csv"}:
        raise subprocess.CalledProcessError(1, ["strix-report", operation], stderr=value)
    if status != b"ok":
        raise OSError(value)
    return value


def object_csv_row(fields: tuple[str, ...]) -> str:
    """Encode the six report fields as one spreadsheet-safe CSV row."""
    return str(_exchange("csv", fields))


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir).absolute()
    try:
        data = _exchange("read", path)
    except OSError as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    _exchange("write", run_record_path(run_dir).absolute(), run_record)


def reporter_path() -> str:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    return str(binary)


def format_record(operation: str, data: dict[str, Any]) -> str:
    return str(_exchange(operation, data))


def format_document(operation: str, data: dict[str, Any]) -> dict[str, Any]:
    return dict(_exchange(operation, data))


def publish_artifact(kind: str, destination: Path, data: object) -> None:
    _exchange(kind, destination.absolute(), data)


def write_executive_report(run_dir: Path, final_scan_result: str) -> None:
    publish_artifact("executive", run_dir / "penetration_test_report.md", final_scan_result)


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    published = _exchange(
        "findings", run_dir.absolute(), sorted(saved_vuln_ids), vulnerability_reports
    )
    saved_vuln_ids.update(published)
    return len(published)
