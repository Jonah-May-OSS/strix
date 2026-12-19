"""Per-run notes storage — mirrored to {state_dir}/notes.json."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix import storage
from strix.tools.nullish import clean_optional


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


_notes_storage: dict[str, dict[str, Any]] = {}
_notes_lock = threading.RLock()
_NOTE_ID_GENERATION_ATTEMPTS = 1024

_notes_path: Path | None = None


_caller_identity = storage.record_author


def _generate_note_id() -> str | None:
    return storage.unused_record_id(_notes_storage, uuid.uuid4, _NOTE_ID_GENERATION_ATTEMPTS)


def hydrate_notes_from_disk(state_dir: Path) -> None:
    global _notes_path  # noqa: PLW0603
    with _notes_lock:
        _notes_path = state_dir / "notes.json"
        storage.restore_records(_notes_storage, _notes_path, logger)


def _persist() -> None:
    with _notes_lock:
        storage.persist_records(_notes_storage, _notes_path, logger)


def _create_note_impl(
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]:
    with _notes_lock:
        try:
            result = storage.create_note(
                _notes_storage,
                _generate_note_id,
                title,
                content,
                category,
                tags,
                agent_id,
                agent_name,
            )
        except (ValueError, TypeError) as e:
            return {"success": False, "error": f"Failed to create note: {e}", "note_id": None}
        if result["success"]:
            _persist()
        return result


def _list_notes_impl(
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
    caller_agent_id: str | None = None,
) -> dict[str, Any]:
    with _notes_lock:
        return storage.note_listing(
            _notes_storage,
            category=clean_optional(category),
            tags=tags,
            search=clean_optional(search),
            include_content=include_content,
            caller_agent_id=caller_agent_id,
        )


def _get_note_impl(note_id: str, caller_agent_id: str | None = None) -> dict[str, Any]:
    with _notes_lock:
        try:
            result = storage.get_note(_notes_storage, note_id, caller_agent_id)
        except (ValueError, TypeError) as e:
            return {"success": False, "error": f"Failed to get note: {e}", "note": None}
        return result


def _update_note_impl(
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    with _notes_lock:
        try:
            result = storage.update_note(_notes_storage, note_id, title, content, tags)
        except (ValueError, TypeError) as e:
            return {"success": False, "error": f"Failed to update note: {e}"}
        if result["success"]:
            _persist()
        return result


def _delete_note_impl(note_id: str) -> dict[str, Any]:
    with _notes_lock:
        try:
            result = storage.delete_note(_notes_storage, note_id)
        except (ValueError, TypeError) as e:
            return {"success": False, "error": f"Failed to delete note: {e}"}
        if result["success"]:
            _persist()
        return result


@function_tool(timeout=30)
async def create_note(
    ctx: RunContextWrapper,
    title: str,
    content: str,
    category: str = "general",
    tags: list[str] | None = None,
) -> str:
    """Document an observation, finding, methodology step, or research note.

    Notes are visible to every agent in the same scan for the lifetime
    of the run; they live in-memory only and are cleared when the
    process exits. Each note records the agent that wrote it, so
    ``list_notes`` / ``get_note`` show the author (``agent_name``) and
    flag your own notes with ``by_you``.

    For actionable tasks, use ``todo`` instead — notes are for capturing
    information, todos are for tracking work.

    Categories:

    - ``general`` — default, anything that doesn't fit elsewhere.
    - ``findings`` — confirmed vulnerabilities or weaknesses (write
      these up promptly; you'll cite them when filing reports).
    - ``methodology`` — what you tried, what worked, what didn't —
      useful for the final scan report.
    - ``questions`` — open questions / things to come back to.
    - ``plan`` — multi-step plans you want to track.
    - ``wiki`` — long-form repository or target maps.

    Tags are free-form (e.g. ``["sqli", "auth", "critical"]``) — useful
    for later ``list_notes(tags=...)`` filtering.

    Args:
        title: Short headline.
        content: Full note body. Markdown is preserved.
        category: One of the categories above. Default ``"general"``.
        tags: Optional free-form tags.
    """
    agent_id, agent_name = _caller_identity(ctx)
    return json.dumps(
        await asyncio.to_thread(
            _create_note_impl, title, content, category, tags, agent_id, agent_name
        ),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def list_notes(
    ctx: RunContextWrapper,
    category: str | None = None,
    tags: list[str] | None = None,
    search: str | None = None,
    include_content: bool = False,
) -> str:
    """List existing notes — metadata-first by default.

    Filters compose: passing ``category="findings"`` and
    ``tags=["sqli"]`` returns notes that are *both* in the findings
    category AND have at least one of those tags.

    By default each entry includes a ``content_preview`` (first 280
    chars). Set ``include_content=True`` to get full bodies — useful
    when you need to scan many notes; expensive in tokens for large
    notes.

    Each entry also carries the author (``agent_name``) and, for notes
    you wrote yourself, ``by_you: true``.

    Args:
        category: Filter by category.
        tags: Filter to notes that have any of these tags.
        search: Substring match against title and content.
        include_content: When False (default) entries have a preview;
            when True the full ``content`` is included.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await asyncio.to_thread(
            _list_notes_impl,
            category=category,
            tags=tags,
            search=search,
            include_content=include_content,
            caller_agent_id=caller_agent_id,
        ),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def get_note(ctx: RunContextWrapper, note_id: str) -> str:
    """Fetch one note by its 6-char ID. Returns the full content.

    Args:
        note_id: Note id from ``create_note`` or a ``list_notes`` entry.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    return json.dumps(
        await asyncio.to_thread(_get_note_impl, note_id, caller_agent_id),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def update_note(
    ctx: RunContextWrapper,
    note_id: str,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | None = None,
) -> str:
    """Update a note's title, content, or tags.

    Pass ``None`` for any field you want left unchanged. Replacing
    ``content`` is a full overwrite — to append, fetch first with
    ``get_note``, concat, and pass the result.

    Args:
        note_id: Target note's 6-char ID.
        title: New title, or ``None`` to keep.
        content: New content, or ``None`` to keep.
        tags: New tags list, or ``None`` to keep.
    """
    return json.dumps(
        await asyncio.to_thread(
            _update_note_impl,
            note_id=note_id,
            title=title,
            content=content,
            tags=tags,
        ),
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=30)
async def delete_note(ctx: RunContextWrapper, note_id: str) -> str:
    """Delete a note.

    Args:
        note_id: Note id to delete.
    """
    return json.dumps(
        await asyncio.to_thread(_delete_note_impl, note_id), ensure_ascii=False, default=str
    )
