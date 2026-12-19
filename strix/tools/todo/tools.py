"""Per-agent todo tools — mirrored to {state_dir}/todos.json."""

from __future__ import annotations

import json
import logging
import threading
import uuid
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix import storage


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


VALID_PRIORITIES = storage.VALID_PRIORITIES
VALID_STATUSES = storage.VALID_STATUSES
_normalize_priority = storage._normalize_priority
_coerce_priority = storage._coerce_priority
_normalize_todo_ids = storage._normalize_todo_ids
_normalize_bulk_updates = storage._normalize_bulk_updates
_normalize_bulk_todos = storage._normalize_bulk_todos
_apply_single_update = storage._apply_single_update

_todos_storage: dict[str, dict[str, dict[str, Any]]] = {}

_todos_path: Path | None = None
_todos_io_lock = threading.RLock()


def hydrate_todos_from_disk(state_dir: Path) -> None:
    global _todos_path  # noqa: PLW0603
    with _todos_io_lock:
        _todos_path = state_dir / "todos.json"
        storage.restore_records(_todos_storage, _todos_path, logger, grouped=True)


def _persist() -> None:
    with _todos_io_lock:
        storage.persist_records(_todos_storage, _todos_path, logger)


def _agent_id_from(ctx: RunContextWrapper) -> str:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    return str(inner.get("agent_id") or "default")


def _get_agent_todos(agent_id: str) -> dict[str, dict[str, Any]]:
    return _todos_storage.setdefault(agent_id, {})


def _write_todos(agent_id: str, operation: Any, value: str, **kwargs: Any) -> str:
    with _todos_io_lock:
        try:
            result = operation(_get_agent_todos(agent_id), value, **kwargs)
        except (ValueError, TypeError) as e:
            prefix = "Failed to create todo: " if operation is storage.create_todos else ""
            result = {"success": False, "error": f"{prefix}{e}"}
        if result["success"] or any(result.get(key) for key in ("updated", "marked", "deleted")):
            _persist()
        return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def create_todo(ctx: RunContextWrapper, todos: str) -> str:
    """Create one or many todos for the current agent.

    Always pass a list, even for a single todo (wrap it in a one-item array).

    Each agent (including subagents) has its **own private todo list** —
    your todos don't leak to other agents and vice versa.

    When to use:

    - Planning multi-step assessments with parallel workstreams.
    - Tracking work you'll come back to later.
    - Breaking down complex scopes (per-endpoint, per-target, per-vuln-class).

    When NOT to use:

    - Simple linear workflows where progress is obvious.
    - Single quick task — just do it.

    Args:
        todos: JSON array of todo objects. For one todo, pass a one-item
            list. Each object's fields:

            - ``title`` (str, **required**): short actionable title,
              e.g. ``"Test /api/admin for IDOR"``.
            - ``description`` (str, optional): extra context or
              acceptance criteria.
            - ``priority`` (str, optional): one of ``"low"`` /
              ``"normal"`` / ``"high"`` / ``"critical"``. Anything else,
              including omitting it, falls back to ``"normal"`` rather
              than failing.

            Example: ``[{"title": "Probe /admin", "priority": "high"},
            {"title": "Check JWT alg=none"}]``.

        A title already on the list, or repeated within this call, is
        skipped rather than duplicated; skipped titles come back under
        ``skipped``.
    """
    return _write_todos(_agent_id_from(ctx), storage.create_todos, todos, new_uuid=uuid.uuid4)


@function_tool(timeout=30)
async def list_todos(
    ctx: RunContextWrapper,
    status: str | None = None,
    priority: str | None = None,
) -> str:
    """List the current agent's todos, sorted by status then priority.

    Sort order: status (done → in_progress → pending), then priority
    within each status (critical → high → normal → low).

    Args:
        status: Filter — ``"pending"`` / ``"in_progress"`` / ``"done"``.
        priority: Filter — ``"low"`` / ``"normal"`` / ``"high"`` /
            ``"critical"``.
    """
    with _todos_io_lock:
        try:
            result = storage.todo_listing(_get_agent_todos(_agent_id_from(ctx)), status, priority)
        except (ValueError, TypeError) as e:
            result = {
                "success": False,
                "error": f"Failed to list todos: {e}",
                "todos": [],
                "filtered_count": 0,
                "total_count": 0,
                "summary": dict.fromkeys(VALID_STATUSES, 0),
            }
        return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def update_todo(ctx: RunContextWrapper, updates: str) -> str:
    """Update one or many todos.

    Always pass a list, even for a single update (wrap it in a one-item
    array).

    For toggling status only, prefer the dedicated ``mark_todo_done`` /
    ``mark_todo_pending`` tools — they're simpler and accept the same
    list-of-ids form.

    Args:
        updates: JSON array of update objects. For one update, pass a
            one-item list. Each object's fields:

            - ``todo_id`` (str, **required**): ID returned by
              ``create_todo``.
            - ``title`` (str, optional): new title.
            - ``description`` (str, optional): new description (empty
              string clears it).
            - ``priority`` (str, optional): one of ``"low"`` /
              ``"normal"`` / ``"high"`` / ``"critical"``.
            - ``status`` (str, optional): one of ``"pending"`` /
              ``"in_progress"`` / ``"done"``.

            Omitted fields stay unchanged. Example:
            ``[{"todo_id": "abc", "status": "in_progress",
            "priority": "high"}]``.
    """
    return _write_todos(_agent_id_from(ctx), storage.update_todos, updates)


def _mark(*, agent_id: str, todo_ids: str, new_status: str) -> str:
    return _write_todos(agent_id, storage.change_todos, todo_ids, new_status=new_status)


@function_tool(timeout=30)
async def mark_todo_done(ctx: RunContextWrapper, todo_ids: str) -> str:
    """Mark one or many todos as done.

    Always pass a list, even for a single ID (wrap it in a one-item array).

    Args:
        todo_ids: JSON array of todo IDs to mark done. For one todo,
            pass a one-item list.
    """
    return _mark(agent_id=_agent_id_from(ctx), todo_ids=todo_ids, new_status="done")


@function_tool(timeout=30)
async def mark_todo_pending(ctx: RunContextWrapper, todo_ids: str) -> str:
    """Reset one or many todos to pending (e.g., to retry a failed task).

    Always pass a list, even for a single ID (wrap it in a one-item array).

    Args:
        todo_ids: JSON array of todo IDs to reset to pending. For one
            todo, pass a one-item list.
    """
    return _mark(agent_id=_agent_id_from(ctx), todo_ids=todo_ids, new_status="pending")


@function_tool(timeout=30)
async def delete_todo(ctx: RunContextWrapper, todo_ids: str) -> str:
    """Delete one or many todos. Removes them entirely (no soft-delete).

    Always pass a list, even for a single ID (wrap it in a one-item array).

    Args:
        todo_ids: JSON array of todo IDs to delete. For one todo, pass
            a one-item list.
    """
    return _write_todos(_agent_id_from(ctx), storage.change_todos, todo_ids, new_status=None)
