from collections.abc import Iterator
from typing import Any

from strix.interface.viewer.native import _ReportPipe

SCAN_MODES: tuple[str, ...]
SCOPE_MODES: tuple[str, ...]
MAX_TERMINAL_EVENTS: int
MAX_TERMINAL_VULNERABILITIES: int
_pipe: _ReportPipe

def wire_bytes(message: dict[str, Any]) -> bytes: ...
def project(operation: str, value: Any) -> Any: ...

class StateProjection:
    def __init__(self) -> None: ...
    def frame(
        self, state: dict[str, Any], revision: int, previous: bytes | None
    ) -> tuple[bytes, bytes]: ...

def project_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]: ...
def single_event(
    previous: bytes, row: dict[str, Any], revision: int
) -> tuple[bytes, list[bytes]]: ...
def project_snapshot(
    name: str, source: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[bytes]]: ...
def collection_diff(
    name: str, rows: list[dict[str, Any]], previous: bytes | None
) -> tuple[bytes, bool, list[dict[str, Any]]]: ...
def collection_frames(
    name: str, revision: int, values: list[dict[str, Any]], base_revision: int | None
) -> Iterator[bytes]: ...
