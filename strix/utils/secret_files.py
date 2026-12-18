"""Binding for private, atomic native writes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from pathlib import Path

SECRET_FILE_MODE = 0o600


def write_secret_text(path: Path, text: str) -> None:
    local_policy("private", path=str(path.absolute()), text=text)
