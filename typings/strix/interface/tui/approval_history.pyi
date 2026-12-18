from pathlib import Path
from typing import Any

HISTORY_DIR: Path
_history: Any

def record_approval_history(
    run_dir: Path, agent_id: str, content: str, summary: str | None = None
) -> None: ...
def transcript_frame(run_dir: Path, previous: str | None) -> bytes: ...
def history_json(run_dir: Path) -> bytes: ...
