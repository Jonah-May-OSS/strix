from pathlib import Path
from typing import Any

from rich.console import Console

def sanitize_terminal_text(value: object) -> str: ...
def terminal_markup(value: object) -> str: ...
def print_account(
    console: Console,
    view: str,
    record: dict[str, Any],
    *,
    show: bool = False,
    external: bool = False,
    path: Path | None = None,
) -> None: ...
