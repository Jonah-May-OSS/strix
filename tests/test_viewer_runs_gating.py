"""Integration tests for embedded viewer assets and named run selection."""

from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from strix.interface.viewer.native import ReportReader, _asset_frame


if TYPE_CHECKING:
    from pathlib import Path


def test_viewer_directory_and_asset_frames_share_one_pipe(tmp_path: Path) -> None:
    default = tmp_path / "alpha"
    other = tmp_path / "beta"
    other.mkdir()
    (other / "run.json").write_text("{}")
    reader = ReportReader()
    try:
        assert reader.directory(default, None) == default
        assert reader.directory(default, "") == default
        assert reader.directory(default, "beta") == other
        mime, index = reader.asset("/")
        assert mime.startswith("text/html")
        assert b"<!doctype html>" in index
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
