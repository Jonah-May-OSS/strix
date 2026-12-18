"""Tests for SARIF repository-context derivation in strix.report.state."""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

from strix.report.state import ReportState


if TYPE_CHECKING:
    from pathlib import Path


def test_repository_context_derives_commit_and_branch_from_clone(tmp_path: Path) -> None:
    repo = tmp_path / "widget"
    repo.mkdir()

    def _git(*args: str) -> None:
        subprocess.run(  # noqa: S603
            ["git", "-C", str(repo), *args],  # noqa: S607
            check=True,
            capture_output=True,
        )

    _git("init", "-b", "main")
    _git("config", "user.email", "t@example.com")
    _git("config", "user.name", "Test")
    (repo / "README.md").write_text("hi", encoding="utf-8")
    _git("add", "README.md")
    _git("commit", "-m", "init")

    head = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "rev-parse", "HEAD"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    state = ReportState(run_name="t")
    state.run_record["targets_info"] = [
        {
            "type": "repository",
            "details": {
                "target_repo": "https://github.com/acme/widget",
                "cloned_repo_path": str(repo),
            },
        }
    ]
    ctx = state._sarif_repository_context()
    assert ctx is not None
    assert ctx["repositoryUri"] == "https://github.com/acme/widget"
    assert ctx["repositoryFullName"] == "acme/widget"
    assert ctx["commitSha"] == head
    assert ctx["branch"] == "main"
    assert ctx["ref"] == "refs/heads/main"

    _git("checkout", "--detach", head)
    assert state._sarif_repository_context() == ctx
    detached = ReportState(run_name="other")
    detached.run_record["targets_info"] = state.run_record["targets_info"]
    ctx = detached._sarif_repository_context()
    assert ctx is not None and ctx["commitSha"] == head
    assert "branch" not in ctx and "ref" not in ctx
