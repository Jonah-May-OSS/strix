import threading
from pathlib import Path
from typing import Any

from agents import FunctionTool

from strix.storage import RecordMirror

_store: RecordMirror

def hydrate_notes_from_disk(state_dir: Path) -> None: ...

create_note: FunctionTool
list_notes: FunctionTool
get_note: FunctionTool
update_note: FunctionTool
delete_note: FunctionTool
_notes_storage: dict[str, dict[str, Any]]
_notes_lock: threading.RLock
_NOTE_ID_GENERATION_ATTEMPTS: int

def _generate_note_id() -> str | None: ...
def _create_note_impl(
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...
def _get_note_impl(note_id: str, caller_agent_id: str | None = None) -> dict[str, Any]: ...
def _list_notes_impl(
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
    caller_agent_id: str | None = None,
) -> dict[str, Any]: ...
def _update_note_impl(
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]: ...
def _delete_note_impl(note_id: str) -> dict[str, Any]: ...
