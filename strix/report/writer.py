"""Bridge application records to the Rust artifact writer."""

from __future__ import annotations

import atexit
import json
from pathlib import Path
from typing import Any

from strix.core.paths import run_record_path
from strix.interface.viewer.native import _ReportPipe, executable


_records = _ReportPipe("run-records")
atexit.register(_records.close)


def _exchange(operation: str, *values: object) -> Any:
    fields = []
    for index, value in enumerate(values):
        try:
            encoded = json.dumps(
                value, ensure_ascii=False, allow_nan=False, default=str, separators=(",", ":")
            ).encode()
        except (ValueError, TypeError):
            if operation != "publish-run" or index != len(values) - 1:
                raise
            # Invalid optional evidence must not suppress the required records.
            # An empty object is rejected by the Rust coverage validator.
            encoded = b"{}"
        fields.append(encoded)
    request = b"\t".join((operation.encode(), *fields))
    fields.clear()
    try:
        timeout = 30 if operation in {"read", "write", "csv"} else 120
        response = _records.exchange(Path(reporter_path()), request, timeout=timeout)
        status, payload = response.split(b"\t", 1)
        value = json.loads(payload)
    except ValueError as exc:
        raise OSError("Invalid run record worker response") from exc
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


def repository_context(targets: object) -> dict[str, Any] | None:
    result = _exchange("repo-context", targets)
    return dict(result) if result else None


def publish_run(
    run_dir: Path,
    record: dict[str, Any],
    reports: list[dict[str, Any]],
    saved: set[str],
    *,
    coverage: dict[str, Any] | None = None,
    executive: str | None = None,
    tool_version: str | None = None,
    context: dict[str, Any] | None = None,
    deleted: bool = False,
) -> list[str]:
    options = {
        "executive": executive,
        "tool_version": tool_version,
        "repository_context": context,
        "deleted": deleted,
    }
    result = _exchange(
        "publish-run",
        run_record_path(run_dir).absolute(),
        record,
        options,
        sorted(saved),
        reports,
        coverage,
    )
    saved.update(result["published"])
    return list(result["warnings"])


def finding_record(operation: str, payload: object) -> dict[str, Any] | None:
    value = _exchange(f"finding-{operation}", payload)
    return dict(value) if value is not None else None


def next_finding_id(ids: list[object]) -> str:
    return str(_exchange("finding-next", ids))
