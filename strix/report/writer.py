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
        if operation == "snapshot" and status == b"ok" and payload != b"null":
            usage, document = payload.split(b"\t", 1)
            return json.loads(document), usage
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


def restore_report(run_dir: Path) -> tuple[dict[str, Any], bytes]:
    """Keep the private ledger input serialized until the accounting worker reads it."""
    path = run_record_path(run_dir).absolute()
    try:
        result = _exchange("snapshot", path)
    except OSError as exc:
        raise RuntimeError(f"Cannot restore report at {path}: {exc}") from exc
    if not isinstance(result, tuple):
        raise TypeError(f"run.json at {path} is not an object")
    snapshot, usage = result
    return snapshot, usage


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    _exchange("write", run_record_path(run_dir).absolute(), run_record)


def reporter_path() -> str:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    return str(binary)


def format_document(operation: str, data: dict[str, Any]) -> dict[str, Any]:
    return dict(_exchange(operation, data))


def usage_deadline(started_ns: int, finished_ns: int) -> int:
    """Read the next usage publication deadline in host monotonic nanoseconds."""
    patch = format_document(
        "report-state",
        {"action": "usage_deadline", "started_ns": started_ns, "finished_ns": finished_ns},
    )
    return int(patch["deadline_ns"])


def repository_context(targets: object) -> dict[str, Any] | None:
    result = _exchange("repo-context", targets)
    return dict(result) if result else None


def publish_run(
    run_dir: Path,
    record: dict[str, Any],
    reports: list[dict[str, Any]],
    *,
    coverage: dict[str, Any] | None = None,
    executive: str | None = None,
    tool_version: str | None = None,
    context: dict[str, Any] | None = None,
) -> list[str]:
    options = {
        "executive": executive,
        "tool_version": tool_version,
        "repository_context": context,
    }
    result = _exchange(
        "publish-run",
        run_record_path(run_dir).absolute(),
        record,
        options,
        reports,
        coverage,
    )
    return list(result["warnings"])


def finding_record(operation: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    # Keep history positions intact without copying past reasons, titles or
    # identities across the pipe. The worker selects which rows to retain.
    history = payload.get("history")
    if isinstance(history, list):
        payload = {
            **payload,
            "history": [
                {"id": row.get("id")} if isinstance(row, dict) else None for row in history
            ],
        }
    value = _exchange(f"finding-{operation}", payload)
    return dict(value) if value is not None else None


def finish_withdrawal(run_dir: Path, report_id: str, deleted_at: str) -> None:
    """Confirm the committed withdrawal after the persistence callback returns."""
    _exchange(
        "finish-withdrawal",
        run_record_path(run_dir).absolute(),
        {"id": report_id, "deleted_at": deleted_at},
    )
