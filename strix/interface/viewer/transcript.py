"""Build the JSON payloads the viewer SPA consumes from a run directory."""

from __future__ import annotations

import json
import logging
import os
import subprocess
from typing import TYPE_CHECKING, Any

from strix.core.paths import run_record_path
from strix.interface.viewer.native import executable, run_native, saved_data


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)


def native_transcript(run_dir: Path) -> bytes | None:
    """Run only the configured absolute executable or a sibling of the interpreter.

    Never search the working directory or PATH for a program to read a report.
    The reader emits one complete object and never receives approval history.
    """
    report = (
        None
        if os.getenv("STRIX_TRANSCRIPT_BIN")
        else executable("strix-report", "STRIX_REPORT_BIN")
    )
    if report is not None:
        command = [str(report), "transcript"]
    else:
        binary = executable("strix-transcript", "STRIX_TRANSCRIPT_BIN")
        if binary is None:
            return None
        command = [str(binary)]
    try:
        body = run_native([*command, str(run_dir.absolute())])
    except (OSError, subprocess.SubprocessError):
        logger.warning("Native transcript reader failed")
        return None
    if not body.startswith(b'{"agents":[') or not body.endswith(b"]}"):
        logger.warning("Unexpected native transcript format")
        return None
    return body


def read_run_summary(run_dir: Path) -> dict[str, Any]:
    """The ``run.json`` record plus a computed ``finished`` flag."""
    return dict(json.loads(saved_data(run_dir, "display")))


def runtime_status(run_dir: Path) -> str | None:
    """Read local application state independently of the report executable."""
    try:
        record = json.loads(run_record_path(run_dir).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return record.get("status") if isinstance(record, dict) else None
