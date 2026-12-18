"""Integration tests for embedded viewer assets and named run selection."""

from __future__ import annotations

import json
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from strix.interface.viewer.native import ReportReader, _asset_frame


if TYPE_CHECKING:
    from pathlib import Path


def _make_run(base: Path, name: str, *, severity: str = "high") -> Path:
    run_dir = base / "strix_runs" / name
    run_dir.mkdir(parents=True)
    record = {
        "run_name": name,
        "targets_info": [{"original": f"https://{name}.example.com"}],
        "scan_mode": "deep",
        "status": "completed",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:10:00Z",
    }
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"title": "v", "severity": severity}]), encoding="utf-8"
    )
    return run_dir


def test_viewer_directory_and_asset_frames_share_one_pipe(tmp_path: Path) -> None:
    default = _make_run(tmp_path, "alpha")
    other = _make_run(tmp_path, "beta")
    reader = ReportReader()
    try:
        assert reader.directory(default, None) == default
        assert reader.directory(default, "") == default
        assert reader.directory(default, "beta") == other
        mime, index = reader.asset("/")
        assert mime.startswith("text/html")
        assert b"<!doctype html>" in index
        script = index.split(b'src="./', 1)[1].split(b'"', 1)[0].decode()
        mime, js = reader.asset(script)
        assert mime == "text/javascript"
        assert len(js) > 1024
        assert reader.directory(default, "../secret") is None
        assert reader.directory(default, "beta") == other
    finally:
        reader.close()


def test_asset_frames_reject_truncation_and_oversized_payloads() -> None:
    with pytest.raises(OSError, match="Truncated"):
        _asset_frame(b"image/png\t12\n", BytesIO(b"short"))
    for invalid in (b"bad\n", b"text/html\t0\n", b"text/css\t16777217\n"):
        with pytest.raises(ValueError, match="Invalid asset"):
            _asset_frame(invalid, BytesIO())
