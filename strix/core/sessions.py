"""SDK session helpers for Strix agents."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from agents.items import ItemHelpers
from agents.memory import SQLiteSession

from strix import storage


scrub_images_from_items = storage.scrub_images_from_items


if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Iterator

    from agents.memory import Session


logger = logging.getLogger(__name__)


class _PooledConnectionSession(SQLiteSession):
    @contextmanager
    def _locked_connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock, storage.session_connection(self) as connection:
            yield connection


open_agent_session = storage.open_agent_session
session_write_lock = storage.session_write_lock


async def seed_initial_input(session: Session, initial_input: Any) -> bool:
    """Commit an agent's opening identity/task input before its first run cycle."""
    items = ItemHelpers.input_to_new_input_list(initial_input)
    if not items:
        return False
    async with session_write_lock(session):
        if await session.get_items():
            return False
        await session.add_items(items)
    return True


async def _rewrite_session(
    session: Session,
    *,
    replacement: list[Any] | None = None,
    expected_len: int | None = None,
    max_images: int | None = None,
) -> bool:
    """Hold the write lock from the snapshot through commit or restoration."""
    async with session_write_lock(session):
        change = storage.session_rewrite(
            await session.get_items(),
            replacement=replacement,
            expected_len=expected_len,
            max_images=max_images,
        )
        if change is None:
            return False
        original, rebuilt = change
        await session.clear_session()
        try:
            await session.add_items(rebuilt)
        except Exception:
            logger.exception("session rewrite failed; restoring original items")
            await session.clear_session()
            await session.add_items(original)
            raise
        return True


async def replace_session_items(
    session: Session,
    new_items: list[Any],
    *,
    expected_len: int | None = None,
) -> bool:
    """Skip stale replacements if another writer changed the item count."""
    return await _rewrite_session(session, replacement=new_items, expected_len=expected_len)


async def strip_all_images_from_session(session: Session) -> bool:
    """Replace every image tool output with a text placeholder (rejection recovery)."""

    return await _rewrite_session(session)


async def enforce_image_budget(session: Session, max_images: int) -> bool:
    """Keep only the most recent image outputs under the session write lock."""
    if max_images < 0:
        return False
    return await _rewrite_session(session, max_images=max_images)
