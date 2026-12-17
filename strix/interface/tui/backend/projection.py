"""Transport for the terminal's private Rust projection worker."""

from __future__ import annotations

import atexit
import json
from typing import TYPE_CHECKING, Any

from strix.interface.tui.backend.protocol import PROTOCOL_VERSION
from strix.interface.viewer.native import _ReportPipe, executable


if TYPE_CHECKING:
    from collections.abc import Iterator


SCAN_MODES = ("quick", "standard", "deep")
SCOPE_MODES = ("auto", "diff", "full")
MAX_TERMINAL_EVENTS = 5_000
MAX_TERMINAL_VULNERABILITIES = 1_000

_pipe = _ReportPipe("terminal-projection")
atexit.register(_pipe.close)


_encoder = json.JSONEncoder(default=str, ensure_ascii=False, separators=(",", ":"))


def _encode(value: Any) -> bytes:
    return _encoder.encode(value).encode()


def _exchange(operation: str, payload: bytes) -> bytes:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    response = _pipe.exchange(binary, operation.encode() + b"\t" + payload)
    return response.removesuffix(b"\n")


def wire_bytes(message: dict[str, Any]) -> bytes:
    return _exchange("wire", _encode(message))


def project(operation: str, value: Any) -> Any:
    return json.loads(_exchange(operation, _encode(value)))


class StateProjection:
    """Reuse only this controller's last small snapshot, with a fresh result per caller."""

    def __init__(self) -> None:
        self._last: tuple[bytes, bytes] | None = None

    def snapshot(self, state: dict[str, Any]) -> dict[str, Any]:
        payload = _encode(state)
        cached = self._last
        if cached is not None and cached[0] == payload:
            reply = cached[1]
        else:
            reply = _exchange("state", payload)
            self._last = (
                (payload, reply)
                if len(payload) <= 48 * 1024 and not state["pending_approvals"]
                else None
            )
        result: dict[str, Any] = json.loads(reply)
        return result


def _batches(items: list[dict[str, Any]], target: int) -> Iterator[tuple[int, bytes]]:
    """Bound pipe traffic independently of the terminal's wire frame limit."""
    start = 0
    batch = bytearray(b"[")
    for index, item in enumerate(items):
        row = _encode(item)
        if len(batch) > 1 and len(batch) + len(row) > target:
            batch.extend(b"]")
            yield start, bytes(batch)
            start = index
            batch = bytearray(b"[")
        if len(batch) > 1:
            batch.extend(b",")
        batch.extend(row)
    batch.extend(b"]")
    yield start, bytes(batch)


def project_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    if items:
        for _, batch in _batches(items, 512 * 1024):
            output.extend(json.loads(_exchange("items", batch)))
    return output


def collection_frames(
    name: str, revision: int, values: list[dict[str, Any]], base_revision: int | None
) -> Iterator[bytes]:
    """Yield complete encoded frames. An empty bootstrap still completes the collection."""
    for offset, rows in _batches(values, 4 * 1024 * 1024):
        header = _encode(
            {
                "version": PROTOCOL_VERSION,
                "collection": name,
                "revision": revision,
                "base_revision": base_revision,
                "offset": offset,
                "total": len(values),
            }
        )
        response = _exchange("frames", b"".join((header[:-1], b',"rows":', rows, b"}")))
        yield from response.split(b"\t")
