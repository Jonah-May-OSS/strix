"""Integration tests for embedded viewer assets and named run selection."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.interface.viewer.native import ReportReader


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
