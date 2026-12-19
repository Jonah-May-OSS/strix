import sqlite3
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

TRUNCATION_NOTICE: str

def session_connection(session: object) -> AbstractContextManager[sqlite3.Connection]: ...
def parse_approval(content: str, categories: frozenset[str]) -> tuple[bool, str, str]: ...
def approval_text(response: object) -> str: ...
def pending_approvals(pending: dict[str, Any]) -> list[dict[str, Any]]: ...
def emit_approval(
    sink: Callable[[dict[str, Any]], None] | None,
    event: dict[str, Any],
    event_type: str,
    **fields: Any,
) -> None: ...
def approval_summary(tool: str, args: dict[str, Any]) -> str: ...
def run_snapshot(source: object) -> dict[str, Any]: ...
def decode_snapshot(snap: dict[str, Any]) -> dict[str, Any]: ...
def save_records(path: Path, records: dict[str, Any]) -> None: ...
def load_records(path: Path, *, grouped: bool = ...) -> dict[str, Any] | None: ...
def scrub_images_from_items(items: list[Any], *, text: str = ...) -> list[Any]: ...
def redact_images(items: list[Any], max_images: int | None = ...) -> tuple[list[Any], bool]: ...
def head_tail(
    text: str,
    max_lines: int,
    max_bytes: int,
    *,
    notice_templates: tuple[str, ...] = ...,
    sample_path: str = ...,
) -> tuple[str, str, int, int] | None: ...
def join_preview(head: str, tail: str, notice: str) -> str: ...
def bound_text(text: str, *, max_lines: int, max_bytes: int) -> str: ...
def sorted_todos(
    records: dict[str, dict[str, Any]], *, status: str | None = ..., priority: str | None = ...
) -> list[dict[str, Any]]: ...
def list_notes(
    records: dict[str, dict[str, Any]],
    *,
    category: str | None = ...,
    tags: list[str] | None = ...,
    search: str | None = ...,
    include_content: bool = ...,
    caller_agent_id: str | None = ...,
) -> list[dict[str, Any]]: ...
def mark_authorship(
    entry: dict[str, Any], note: dict[str, Any], caller_agent_id: str | None
) -> dict[str, Any]: ...

VALID_PRIORITIES: list[str]
VALID_STATUSES: list[str]
VALID_OUTCOMES: tuple[str, ...]

def record_author(ctx: Any) -> tuple[str | None, str | None]: ...
def unused_record_id(
    records: dict[str, Any], new_uuid: Callable[[], Any], attempts: int
) -> str | None: ...
def coverage_entries(records: dict[str, Any]) -> list[dict[str, Any]]: ...
def coverage_listing(
    entries: list[dict[str, Any]],
    *,
    outcome: str | None,
    surface: str | None,
    caller_agent_id: str | None,
) -> dict[str, Any]: ...
def outcome_counts(entries: list[dict[str, Any]]) -> dict[str, int]: ...
def validate_coverage(
    *, surface: str, risk_area: str, outcome: str, evidence: str
) -> tuple[str, list[str]]: ...
def _normalize_priority(priority: str | None, default: str = "normal") -> str: ...
def _coerce_priority(priority: str | None, default: str = "normal") -> str: ...
def _normalize_todo_ids(raw_ids: Any) -> list[str]: ...
def _normalize_bulk_updates(raw_updates: Any) -> list[dict[str, Any]]: ...
def _normalize_bulk_todos(raw_todos: Any) -> list[dict[str, Any]]: ...
def _apply_single_update(
    agent_todos: dict[str, dict[str, Any]],
    todo_id: str,
    title: str | None = None,
    description: str | None = None,
    priority: str | None = None,
    status: str | None = None,
) -> dict[str, Any] | None: ...
def restore_inventory(records: dict[str, Any], path: Path, logger: Any) -> None: ...
def restore_records(
    records: dict[str, Any], path: Path, logger: Any, *, grouped: bool = False
) -> None: ...
def persist_records(records: dict[str, Any], path: Path | None, logger: Any) -> None: ...
def note_listing(
    records: dict[str, Any],
    *,
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
    caller_agent_id: str | None = None,
) -> dict[str, Any]: ...
def create_note(
    records: dict[str, Any],
    allocate: Callable[[], str | None],
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...
def update_note(
    records: dict[str, Any],
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]: ...
def get_note(
    records: dict[str, Any], note_id: str, caller_agent_id: str | None = None
) -> dict[str, Any]: ...
def delete_note(records: dict[str, Any], note_id: str) -> dict[str, Any]: ...
def create_todos(
    records: dict[str, Any], todos: Any, new_uuid: Callable[[], Any]
) -> dict[str, Any]: ...
def update_todos(records: dict[str, Any], updates: Any) -> dict[str, Any]: ...
def todo_listing(
    records: dict[str, Any], status: str | None = None, priority: str | None = None
) -> dict[str, Any]: ...
def change_todos(
    records: dict[str, Any], todo_ids: Any, *, new_status: str | None
) -> dict[str, Any]: ...
def insert_entry(
    records: dict[str, Any],
    allocate: Callable[[], str | None],
    *,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]: ...
def revise_entry(
    records: dict[str, Any],
    *,
    entry_id: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]: ...
def source_roots(local_sources: list[dict[str, Any]] | None) -> list[str]: ...
def validate_workspace_file(
    entry: dict[str, Any], taken: list[str], root: str, logger: Any
) -> tuple[str | None, bytes | None]: ...
def render_record(
    operation: Callable[..., dict[str, Any]], /, *args: Any, **kwargs: Any
) -> str: ...

class RecordMirror:
    def __init__(self, name: str, logger: Any) -> None: ...
    @property
    def records(self) -> dict[str, dict[str, Any]]: ...
    @property
    def lock(self) -> threading.RLock: ...
    path: Path | None
    def hydrate(self, state_dir: Path) -> None: ...
    def flush(self) -> None: ...
    def todos(
        self, ctx: object, operation: Callable[..., dict[str, Any]], value: Any = ..., **kwargs: Any
    ) -> str: ...
    def entries(self) -> list[dict[str, Any]]: ...
    def outcome_counts(self) -> dict[str, int]: ...
    def list_entries(
        self, *, outcome: str | None, surface: str | None, caller_agent_id: str | None
    ) -> dict[str, Any]: ...
    def list_notes(
        self,
        category: str | None = None,
        tags: list[str] | None = None,
        search: str | None = None,
        include_content: bool = False,
        caller_agent_id: str | None = None,
    ) -> dict[str, Any]: ...
    def create_note(
        self,
        allocate: Callable[[], str | None],
        title: str,
        content: str,
        category: str = "general",
        tags: list[str] | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
    ) -> dict[str, Any]: ...
    def update_note(
        self,
        note_id: str,
        title: str | None = None,
        content: str | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]: ...
    def get_note(self, note_id: str, caller_agent_id: str | None = None) -> dict[str, Any]: ...
    def delete_note(self, note_id: str) -> dict[str, Any]: ...
    def record_entry(
        self,
        allocate: Callable[[], str | None],
        *,
        surface: str,
        risk_area: str,
        outcome: str,
        evidence: str,
        agent_id: str | None,
        agent_name: str | None,
    ) -> dict[str, Any]: ...
    def update_entry(
        self,
        *,
        entry_id: str,
        outcome: str,
        evidence: str,
        agent_id: str | None,
        agent_name: str | None,
    ) -> dict[str, Any]: ...
