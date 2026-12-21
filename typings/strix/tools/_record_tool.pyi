from collections.abc import Awaitable, Callable
from typing import Any

from agents import FunctionTool

def record_tool(
    name: str,
    doc: str,
    fields: list[tuple[str, Any, Any]],
    dispatch: Callable[[str, Any, dict[str, Any]], str | Awaitable[str]],
    *,
    timeout: int | None = 30,
    strict: bool = True,
) -> FunctionTool: ...
