"""Summaries of the runs under ./strix_runs, for pickers and listings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from strix.core.paths import runs_base_dir, runtime_state_dir
from strix.interface.viewer.native import saved_data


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
    """Every run with a run.json, newest activity first (run.json mtime)."""
    base = runs_base_dir(cwd=cwd)
    if not base.is_dir():
        return []
    # The reporter reads only saved records. Runtime state stays in the app.
    rows = json.loads(saved_data(base, "summaries"))
    return [
        RunSummary(
            **row,
            resumable=(runtime_state_dir(base / row["run_name"]) / "agents.json").is_file(),
        )
        for row in rows
    ]


__all__ = ["RunSummary", "list_run_summaries"]
