"""Apply the Rust escape table in-process so terminal output stays local."""

from __future__ import annotations

from functools import cache

from strix.utils.local_policy import local_policy


@cache
def _escapes() -> dict[int, str]:
    return {int(k): v for k, v in local_policy("escapes").items()}


def sanitize_terminal_text(value: object) -> str:
    return str(value).translate(_escapes())
