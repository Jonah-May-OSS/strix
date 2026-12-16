"""Small, per-viewer indexes for offline finding lists."""

from __future__ import annotations

import hashlib
import json
import threading
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TextIO

from strix.interface.viewer.native import ReportPages, executable


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


PAGE_SIZE = 50
_SEVERITIES = ("critical", "high", "medium", "low")
_CHUNK = 128 * 1024
_Signature = tuple[int, int, int, int, int] | None


def signature(path: Path) -> _Signature:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def validator(*parts: object) -> str:
    return '"' + hashlib.sha256(repr(parts).encode()).hexdigest() + '"'


def _decode(
    decoder: json.JSONDecoder, stream: TextIO, buf: str, cursor: int
) -> tuple[dict[str, Any], str, int, int]:
    while True:
        try:
            row, end = decoder.raw_decode(buf, cursor)
        except json.JSONDecodeError:
            # Refill geometrically for a single large finding.
            more = stream.read(max(_CHUNK, len(buf) - cursor))
            if not more:
                raise
            buf = buf[cursor:] + more
            cursor = 0
        else:
            return row, buf, cursor, end


def _objects(path: Path) -> Iterator[tuple[dict[str, Any], int, int]]:
    """Decode one object at a time and retain byte offsets into the UTF-8 file."""
    decoder = json.JSONDecoder()
    with path.open(encoding="utf-8", newline="") as stream:
        buf = stream.read(_CHUNK)
        cursor = int(buf.startswith("\ufeff"))
        offset = cursor * 3
        expected = "["
        while True:
            if cursor >= len(buf):
                buf = stream.read(_CHUNK)
                cursor = 0
                if not buf:
                    if expected == "end":
                        return
                    raise ValueError("truncated findings")
            char = buf[cursor]
            if char in " \n\r\t":
                pass
            elif expected == "[" and char == "[":
                expected = "first"
            elif expected in ("first", ",") and char == "]":
                expected = "end"
            elif expected == "," and char == ",":
                expected = "object"
            elif expected in ("first", "object") and char == "{":
                row, buf, cursor, end = _decode(decoder, stream, buf, cursor)
                size = len(buf[cursor:end].encode())
                yield row, offset, size
                offset += size
                cursor = end
                expected = ","
                continue
            else:
                raise ValueError("invalid findings array")
            cursor += 1
            offset += 1


@dataclass(slots=True)
class _Entry:
    key: str
    start: int
    size: int


def _bucket(row: dict[str, Any]) -> str:
    severity = str(row.get("severity") or "").strip().lower()
    return severity if severity in _SEVERITIES else "low"


def _index(path: Path, version: _Signature) -> tuple[list[_Entry], dict[str, int]]:
    groups: dict[str, list[_Entry]] = {severity: [] for severity in _SEVERITIES}
    if version is not None:
        for index, (row, start, size) in enumerate(_objects(path)):
            key = row.get("id")
            if not isinstance(key, str) or not key:
                key = f"vuln-{index + 1}"
            groups[_bucket(row)].append(_Entry(key, start, size))
    counts = {key: len(group) for key, group in groups.items()}
    return [entry for group in groups.values() for entry in group], counts


class Findings:
    """Keep offsets for one active run and only four counters for other runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        binary = executable("strix-report", "STRIX_REPORT_BIN")
        self._native = ReportPages(binary) if binary else None
        if self._native is not None:
            weakref.finalize(self, self._native.close)
        self._current: tuple[Path, _Signature] | None = None
        self._entries: list[_Entry] = []
        self._counts: OrderedDict[tuple[Path, _Signature], dict[str, int]] = OrderedDict()

    def close(self) -> None:
        if self._native is not None:
            self._native.close()

    def _remember(self, key: tuple[Path, _Signature], counts: dict[str, int]) -> None:
        self._counts[key] = counts
        self._counts.move_to_end(key)
        if len(self._counts) > 128:
            self._counts.popitem(last=False)

    def counts(self, run_dir: Path) -> dict[str, int]:
        path = run_dir / "vulnerabilities.json"
        version = signature(path)
        key = path, version
        with self._lock:
            if key in self._counts:
                return self._counts[key]
        counts = dict.fromkeys(_SEVERITIES, 0)
        if self._native is not None:
            counts = self._native.read(run_dir, 0, None)["counts"]
            if signature(path) != version:
                raise ValueError("findings changed while reading")
        elif version is not None:
            for row, _, _ in _objects(path):
                counts[_bucket(row)] += 1
        with self._lock:
            self._remember(key, counts)
        return counts

    def page(
        self, run_dir: Path, page: int, selected: str | None, previous: str | None
    ) -> tuple[str, dict[str, Any] | None]:
        path = run_dir / "vulnerabilities.json"
        version = signature(path)
        tag = validator(path, version, page, selected)
        if previous == tag:
            return tag, None
        key = path, version
        if self._native is not None:
            native_page = self._native.read(run_dir, page, selected)
            if signature(path) != version:
                raise ValueError("findings changed while reading")
            with self._lock:
                self._remember(key, native_page["counts"])
            return tag, native_page
        with self._lock:
            if self._current != key:
                entries, indexed_counts = _index(path, version)
                self._entries = entries
                self._current = key
                self._remember(key, indexed_counts)
            entries = self._entries
            counts = self._counts.get(key)
        if counts is None:
            counts = self.counts(run_dir)
        last = max(1, (len(entries) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(page, last)
        offset = (page - 1) * PAGE_SIZE
        result: dict[str, Any] = {
            "total": len(entries),
            "counts": counts,
            "page": page,
            "pageSize": PAGE_SIZE,
            "items": [],
            "detail": None,
        }
        if entries and page:
            with path.open("rb") as stream:
                for entry in entries[offset : offset + PAGE_SIZE]:
                    stream.seek(entry.start)
                    row = json.loads(stream.read(entry.size))
                    if not isinstance(row, dict):
                        raise ValueError("stale finding offset")  # noqa: TRY004 - the file was replaced
                    result["items"].append(
                        {
                            "id": entry.key,
                            "title": row.get("title")
                            if isinstance(row.get("title"), str)
                            else "Untitled finding",
                            "target": row.get("target")
                            if isinstance(row.get("target"), str)
                            else None,
                            "severity": _bucket(row),
                        }
                    )
                if selected:
                    match = next((item for item in entries if item.key == selected), None)
                    if match:
                        stream.seek(match.start)
                        detail = json.loads(stream.read(match.size))
                        if not isinstance(detail, dict):
                            raise ValueError("stale detail offset")
                        result["detail"] = {**detail, "id": selected}
        if signature(path) != version:
            raise ValueError("findings changed while reading")
        return tag, result
