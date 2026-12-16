"""Small, per-viewer indexes for offline finding lists."""

from __future__ import annotations

import hashlib
import weakref
from typing import TYPE_CHECKING, Any

from strix.interface.viewer.native import ReportPages, executable


if TYPE_CHECKING:
    from pathlib import Path


_Signature = tuple[int, int, int, int, int] | None


def signature(path: Path) -> _Signature:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def validator(*parts: object) -> str:
    return '"' + hashlib.sha256(repr(parts).encode()).hexdigest() + '"'


class Findings:
    """Serve conditional requests using a single Rust index per viewer."""

    def __init__(self) -> None:
        binary = executable("strix-report", "STRIX_REPORT_BIN")
        self._native = ReportPages(binary) if binary else None
        if self._native is not None:
            weakref.finalize(self, self._native.close)

    def close(self) -> None:
        if self._native is not None:
            self._native.close()

    def counts(self, run_dir: Path) -> dict[str, int]:
        _, payload = self.page(run_dir, 0, None, None)
        if payload is None:
            raise ValueError("No findings response")
        return dict(payload["counts"])

    def page(
        self, run_dir: Path, page: int, selected: str | None, previous: str | None
    ) -> tuple[str, dict[str, Any] | None]:
        if self._native is None:
            raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
        path = run_dir / "vulnerabilities.json"
        version = signature(path)
        tag = validator(path, version, page, selected)
        if previous == tag:
            return tag, None
        result = self._native.read(run_dir, page, selected)
        if signature(path) != version:
            raise ValueError("findings changed while reading")
        return tag, result
