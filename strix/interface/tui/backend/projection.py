"""Transport for the terminal's private Rust projection worker."""

from __future__ import annotations

import atexit
import json
from typing import Any

from strix.interface.viewer.native import _ReportPipe, executable


SCAN_MODES = ("quick", "standard", "deep")
SCOPE_MODES = ("auto", "diff", "full")
MAX_TERMINAL_EVENTS = 5_000
MAX_TERMINAL_VULNERABILITIES = 1_000

_pipe = _ReportPipe("terminal-projection")
atexit.register(_pipe.close)


def _encode(value: Any) -> bytes:
    return json.dumps(value, default=str, ensure_ascii=False, separators=(",", ":")).encode()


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


def project_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Batch small rows without copying an entire image-heavy history into one frame."""
    output: list[dict[str, Any]] = []
    batch = bytearray(b"[")
    for item in items:
        if len(batch) > 1:
            batch.extend(b",")
        batch.extend(_encode(item))
        if len(batch) >= 512 * 1024:
            output.extend(json.loads(_exchange("items", bytes(batch) + b"]")))
            batch = bytearray(b"[")
    if len(batch) > 1:
        output.extend(json.loads(_exchange("items", bytes(batch) + b"]")))
    return output
