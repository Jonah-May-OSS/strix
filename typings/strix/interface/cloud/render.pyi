from typing import Any

from rich.console import Console

def json_mode(*, flag: bool) -> bool: ...
def emit(
    console: Console,
    data: Any,
    *,
    as_json: bool,
    row_numbers: bool = ...,
    omit_columns: frozenset[str] = ...,
    hint: str | None = ...,
    view: str | None = ...,
    warning: str | None = ...,
) -> None: ...
def _presentation(
    data: Any, view: str | None
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]: ...
def local_policy(operation: str, **fields: Any) -> Any: ...
