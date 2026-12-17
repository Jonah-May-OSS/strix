"""Private transport for settled terminal messages, separate from report readers."""

from __future__ import annotations

import atexit
import json
import re
from pathlib import Path

from strix.interface.viewer.native import _ReportPipe, executable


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


def history_version(run_dir: Path) -> str:
    version = _request(run_dir, "version")
    if not re.fullmatch(rb"none|[0-9a-f]{64}", version):
        raise OSError("Invalid history version")
    return version.decode("ascii")


def history_json(run_dir: Path) -> bytes:
    body = _request(run_dir, "read")
    if not body.startswith(b"[") or not body.endswith(b"]"):
        raise OSError("Invalid history data")
    return body
