"""Private transport for settled terminal messages, separate from report readers."""

from __future__ import annotations

import atexit
import json
import os
import subprocess
from pathlib import Path

from strix.interface.viewer.native import _ReportPipe, executable, run_native


HISTORY_DIR = Path.home() / ".strix" / "approval-history"
_history = _ReportPipe("private-history")
atexit.register(_history.close)


def _request(run_dir: Path, op: str, **fields: str | None) -> bytes:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    data = {"op": op, "root": str(HISTORY_DIR), "run": str(run_dir.resolve()), **fields}
    try:
        reply = _history.exchange(binary, json.dumps(data, ensure_ascii=False).encode())
    except ValueError as exc:
        raise OSError("Invalid private history response") from exc
    if reply == b"error\n":
        raise OSError("Private history unavailable")
    return reply.removesuffix(b"\n")


def record_approval_history(
    run_dir: Path, agent_id: str, content: str, summary: str | None = None
) -> None:
    if _request(run_dir, "append", agent_id=agent_id, content=content, summary=summary) != b"ok":
        raise OSError("Private history write failed")


def transcript_frame(run_dir: Path, previous: str | None) -> bytes:
    """Request one authorized snapshot. Overrides receive only the public run path."""
    external = None
    if os.getenv("STRIX_TRANSCRIPT_BIN"):
        reader = executable("strix-transcript", "STRIX_TRANSCRIPT_BIN")
        if reader is None:
            raise FileNotFoundError("Missing transcript reader")
        try:
            external = run_native([str(reader), str(run_dir.absolute())]).decode("utf-8")
        except subprocess.SubprocessError as exc:
            raise OSError("Transcript override failed") from exc
    return _request(run_dir, "snapshot", previous=previous, external=external)


def history_json(run_dir: Path) -> bytes:
    body = _request(run_dir, "read")
    if not body.startswith(b"[") or not body.endswith(b"]"):
        raise OSError("Invalid history data")
    return body
