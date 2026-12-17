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
        self._last: tuple[bytes, int, bytes, bytes] | None = None

    def frame(
        self, state: dict[str, Any], revision: int, previous: bytes | None
    ) -> tuple[bytes, bytes]:
        payload = _encode(state)
        cached = self._last
        if cached is not None and cached[0] == payload:
            _, encoded_revision, digest, frame = cached
            if digest == previous:
                return digest, b""
            if encoded_revision == revision:
                return digest, frame

        header = _encode([PROTOCOL_VERSION, revision])
        reply = _exchange("state-frame", header[:-1] + b"," + payload + b"]")
        frame, digest = reply.rsplit(b"\t", 1)
        self._last = (
            (payload, revision, digest, frame)
            if len(payload) <= 48 * 1024 and not state["pending_approvals"]
            else None
        )
        return digest, frame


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


def single_event(previous: bytes, row: dict[str, Any], revision: int) -> tuple[bytes, list[bytes]]:
    """Project and frame the common one-event update in one pipe exchange."""
    args = _encode([row, MAX_TERMINAL_EVENTS, PROTOCOL_VERSION, revision])
    reply = _exchange("single-event", b"[" + previous + b"," + args[1:])
    index, *frames = reply.split(b"\t")
    return index, frames


def project_snapshot(
    name: str, source: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[bytes]]:
    """Receive display rows and their comparison index from the same native pass."""
    rows: list[dict[str, Any]] = []
    indices: list[bytes] = []
    if source:
        for offset, batch in _batches(source, 512 * 1024):
            header = _encode([name, offset])
            reply = _exchange("snapshot-batch", header[:-1] + b"," + batch + b"]")
            body, index = reply.split(b"\t", 1)
            rows.extend(json.loads(body))
            indices.append(index)
    return rows, indices


def collection_diff(
    name: str, rows: list[dict[str, Any]], previous: bytes | None
) -> tuple[bytes, bool, list[dict[str, Any]]]:
    """Resolve native row references without round-tripping their bodies in the plan."""
    token = previous if previous is not None else b"null"
    if name == "events":
        ids = _encode([row.get("id") for row in rows])
        payload = b"[" + token + b"," + ids + b"," + _encode(MAX_TERMINAL_EVENTS) + b"]"
        reply = _exchange("event-diff", payload)
    else:
        rows, batches = project_snapshot(name, rows)
        payload = b"[" + token + b",[" + b",".join(batches) + b"]]"
        reply = _exchange("snapshot-diff", payload)

    index, plan = reply.split(b"\t", 1)
    bootstrap, changes = json.loads(plan)
    if bootstrap:
        return index, True, [rows[change["item"]] for change in changes]
    for change in changes:
        if change["op"] == "upsert":
            change["item"] = rows[change["item"]]
    return index, False, changes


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
