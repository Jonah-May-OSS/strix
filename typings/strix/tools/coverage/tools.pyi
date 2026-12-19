from pathlib import Path
from typing import Any

from agents import FunctionTool

from strix.storage import (
    VALID_OUTCOMES as VALID_OUTCOMES,
)
from strix.storage import (
    RecordMirror,
)

_ENTRY_ID_GENERATION_ATTEMPTS: int

def _generate_entry_id() -> str | None: ...

_store: RecordMirror

def hydrate_coverage_from_disk(state_dir: Path) -> None: ...

record_coverage: FunctionTool
update_coverage: FunctionTool
list_coverage: FunctionTool

def get_coverage_entries() -> list[dict[str, Any]]: ...
def outcome_counts() -> dict[str, int]: ...
def _record_impl(
    *,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]: ...
def _update_impl(
    *,
    entry_id: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]: ...
def _list_impl(
    *, outcome: str | None, surface: str | None, caller_agent_id: str | None
) -> dict[str, Any]: ...
