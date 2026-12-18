from dataclasses import dataclass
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

def list_run_summaries(*, cwd: Path | None = None) -> list[RunSummary]: ...

class PickerUnavailableError(RuntimeError): ...

def pick_run(runs: list[RunSummary], *, runs_dir: str) -> RunSummary | None: ...
