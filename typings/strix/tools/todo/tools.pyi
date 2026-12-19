from pathlib import Path
from typing import Any

from agents import FunctionTool

from strix.storage import (
    VALID_PRIORITIES as VALID_PRIORITIES,
)
from strix.storage import (
    VALID_STATUSES as VALID_STATUSES,
)
from strix.storage import (
    RecordMirror,
)
from strix.storage import (
    _apply_single_update as _apply_single_update,
)
from strix.storage import _coerce_priority as _coerce_priority
from strix.storage import (
    _normalize_bulk_todos as _normalize_bulk_todos,
)
from strix.storage import (
    _normalize_bulk_updates as _normalize_bulk_updates,
)
from strix.storage import (
    _normalize_priority as _normalize_priority,
)
from strix.storage import (
    _normalize_todo_ids as _normalize_todo_ids,
)

_store: RecordMirror

def hydrate_todos_from_disk(state_dir: Path) -> None: ...

create_todo: FunctionTool
list_todos: FunctionTool
update_todo: FunctionTool
mark_todo_done: FunctionTool
mark_todo_pending: FunctionTool
delete_todo: FunctionTool
_todos_storage: dict[str, dict[str, Any]]
