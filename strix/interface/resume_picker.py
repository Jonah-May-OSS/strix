"""Pass saved summaries to the native picker and validate its selection."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

from strix.core.paths import runs_base_dir
from strix.interface.viewer.native import executable, saved_data


if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class RunSummary:
    run_name: str
    target: str
    started_at: str
    ended_at: str
    status: str
    findings: int
    resumable: bool
    title: str = ""


def list_run_summaries(*, cwd: Path | None = None) -> list[RunSummary]:
    rows = json.loads(saved_data(runs_base_dir(cwd=cwd), "summaries"))
    return [RunSummary(**row) for row in rows]


class PickerUnavailableError(RuntimeError):
    """An interactive picker could not return a valid selection."""


def pick_run(runs: list[RunSummary], *, runs_dir: str) -> RunSummary | None:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise PickerUnavailableError(
            "--resume needs a run name when there is no interactive terminal"
        )
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise PickerUnavailableError("Install strix-report or set STRIX_REPORT_BIN")
    # stdout stays attached to the terminal. The child reads keys from the
    # controlling terminal and returns only an index or null on its private pipe.
    payload = json.dumps({"runs_dir": runs_dir, "runs": [vars(row) for row in runs]})
    try:
        result = subprocess.run(  # noqa: S603
            [str(binary), "history-picker"],
            input=payload.encode(),
            stderr=subprocess.PIPE,
            check=True,
        )
        index = json.loads(result.stderr)
    except KeyboardInterrupt:
        return None
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise PickerUnavailableError("Unable to display the saved runs") from exc
    if index is None:
        return None
    if type(index) is int and 0 <= index < len(runs) and runs[index].resumable:
        return runs[index]
    raise PickerUnavailableError("Invalid saved run selection")
