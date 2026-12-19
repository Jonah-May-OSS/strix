"""Read the sandbox files a command names, without executing shell input.

The check is told what a command would run. Shell has no end of ways to start a
file (a wrapper, a pipe, a prefix assignment), so besides the direct interpreter
forms every file the command names is offered, and the reader keeps the text ones.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.workspace_paths import sandbox_path_str

from strix.storage import ReviewFiles, script_paths


__all__ = ["command_files", "script_paths"]


if TYPE_CHECKING:
    from agents.sandbox.types import ExecResult


logger = logging.getLogger(__name__)

_MAX_FILE_BYTES = 64 * 1024
_MAX_TOTAL_FILE_BYTES = 128 * 1024


async def _file_size(session: Any, path: str) -> int | None:
    result = await session.exec("stat", "-L", "-c", "%s", "--", path, shell=False)
    if not result.ok():
        return None
    return int(result.stdout.decode().strip())


async def _file_prefix(session: Any, path: str, limit: int) -> bytes | None:
    workspace_path = sandbox_path_str(await session._validate_path_access(Path(path)))
    result: ExecResult = await session.exec(
        "head",
        "-c",
        str(limit),
        "--",
        "./-" if workspace_path == "-" else workspace_path,
        shell=False,
        timeout=10,
    )
    return result.stdout if result.ok() else None


async def command_files(
    session: Any, args: dict[str, Any]
) -> tuple[dict[str, str], dict[str, int]]:
    """Return file text within the byte budget, and observed sizes of incomplete files."""
    if session is None or not isinstance(args.get("cmd"), str):
        return {}, {}
    workdir = args.get("workdir") or "."
    if not isinstance(workdir, str):
        return {}, {}
    review = ReviewFiles(_MAX_FILE_BYTES, _MAX_TOTAL_FILE_BYTES)
    for path in script_paths(args["cmd"], workdir):
        try:
            size = await _file_size(session, path)
            if size is None:
                continue
            limit = review.read_limit(path, size)
            if not limit:
                continue
            data = await _file_prefix(session, path, limit)
        except Exception:  # noqa: BLE001 - unavailable context must not prevent judging.
            logger.debug("Could not read an approval script", exc_info=True)
            continue
        review.add(path, data)
    logger.debug(
        "Action approval file reads: bytes=%d, files_truncated=%d",
        review.bytes_read,
        len(review.truncated),
    )
    return review.files, review.truncated
