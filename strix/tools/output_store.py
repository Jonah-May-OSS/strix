"""Bound oversized tool results before they enter agent history.

Oversized results are spilled into the sandbox at
``/workspace/.tool-output/<id>.txt``; the agent sees a head + tail slice
plus the path and reads the rest back with its own file tools. The spill writer
is injected by the runner via :func:`configure_spill_writer`.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from strix import storage
from strix.storage import TRUNCATION_NOTICE as _TRUNCATION_NOTICE


bound_text = storage.bound_text


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


_WORKSPACE_SPILL_NOTICE = (
    "[... {lines} lines ({bytes} bytes) truncated — full output saved to {path} "
    "in the sandbox; read it with exec_command (e.g. `sed -n`, `grep`, `cat`) ...]"
)

WORKSPACE_SPILL_DIR = "/workspace/.tool-output"

# Longest possible workspace path, used only to reserve notice bytes.
_SAMPLE_WORKSPACE_PATH = f"{WORKSPACE_SPILL_DIR}/{'0' * 32}.txt"

if TYPE_CHECKING:
    SpillWriter = Callable[[str, str], Awaitable[str | None]]

_spill: dict[str, SpillWriter] = {}


def configure_spill_writer(writer: SpillWriter | None) -> None:
    """Install (or clear) the sandbox-workspace spill writer."""
    if writer is None:
        _spill.pop("writer", None)
    else:
        _spill["writer"] = writer


async def bound_and_store(text: str, *, max_lines: int, max_bytes: int) -> str:
    """Like :func:`bound_text`, but spill the full output into the sandbox and
    point the agent at its path. Degrades to a plain preview if the spill fails.
    """
    parts = storage.head_tail(
        text,
        max_lines,
        max_bytes,
        notice_templates=(_WORKSPACE_SPILL_NOTICE, _TRUNCATION_NOTICE),
        sample_path=_SAMPLE_WORKSPACE_PATH,
    )
    if parts is None:
        return text
    head, tail, dropped_lines, dropped_bytes = parts

    writer = _spill.get("writer")
    if writer is not None:
        path = await writer(uuid.uuid4().hex, text)
        if path is not None:
            notice = _WORKSPACE_SPILL_NOTICE.format(
                lines=dropped_lines, bytes=dropped_bytes, path=path
            )
            return storage.join_preview(head, tail, notice)

    return storage.join_preview(
        head, tail, _TRUNCATION_NOTICE.format(lines=dropped_lines, bytes=dropped_bytes)
    )
