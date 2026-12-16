"""Offline contract checks for local finding submission."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import pytest
import requests

from strix.interface.tickets import run_ticket


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def report(tmp_path: Path) -> Path:
    path = tmp_path / "vulnerabilities.json"
    rows = [
        {
            "id": "vuln-0001",
            "title": "Update dependency",
            "cvss": 0,
            "severity": "low",
            "description": "One\n![image](https://example.org)",
            "remediation_steps": ["Upgrade", "Verify"],
            "poc_script_code": "OMIT_SCRIPT",
            "evidence": "OMIT_EVIDENCE",
        },
        {"id": "vuln-0002", "title": "OMIT_OTHER"},
    ]
    path.write_text(json.dumps(rows), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def post(monkeypatch: pytest.MonkeyPatch) -> Mock:
    mock = Mock()
    monkeypatch.setattr(requests, "post", mock)
    for key in ("GITHUB_TOKEN", "JIRA_EMAIL", "JIRA_API_TOKEN", "STRIX_REQUIRE_PQC"):
        monkeypatch.delenv(key, raising=False)
    return mock


def preview(
    args: list[str], capfd: pytest.CaptureFixture[str], post: Mock
) -> tuple[dict[str, Any], str]:
    assert run_ticket(args) == 0
    post.assert_not_called()
    output = capfd.readouterr()
    assert "OMIT_" not in output.out
    return json.loads(output.out), output.err.split()[-1]


def test_github(report: Path, capfd: pytest.CaptureFixture[str], post: Mock) -> None:
    args = ["github", str(report.parent), "vuln-0001", "--repo", "org/demo"]
    draft, digest = preview(args, capfd, post)
    assert draft["url"] == "https://api.github.com/repos/org/demo/issues"
    assert "\n    ![image]" in draft["payload"]["body"]
    assert "Upgrade\n    Verify" in draft["payload"]["body"]
    assert len(digest) == 64
    assert run_ticket([*args, "--submit", digest]) == 1
    post.assert_not_called()


def test_jira(report: Path, capfd: pytest.CaptureFixture[str], post: Mock) -> None:
    args = [
        "jira",
        str(report),
        "vuln-0001",
        "--site",
        "demo.atlassian.net",
        "--project",
        "SEC",
        "--issue-type",
        "Bug",
    ]
    draft, digest = preview(args, capfd, post)
    assert draft["url"] == "https://demo.atlassian.net/rest/api/3/issue"
    fields = draft["payload"]["fields"]
    assert fields["project"] == {"key": "SEC"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert fields["description"]["type"] == "doc"
    assert fields["description"]["version"] == 1
    assert len(digest) == 64
    assert run_ticket([*args, "--submit", digest]) == 1
    post.assert_not_called()


def test_changed_preview_and_missing_credentials(
    report: Path, capfd: pytest.CaptureFixture[str], post: Mock
) -> None:
    args = ["github", str(report), "vuln-0001", "--repo", "org/demo"]
    _, digest = preview(args, capfd, post)
    submit = ["--submit", digest]
    assert run_ticket(args + submit) == 1
    assert run_ticket([*args[:-1], "other/demo", *submit]) == 1
    report.write_text(report.read_text().replace("Update dependency", "Changed"))
    assert run_ticket(args + submit) == 1
    post.assert_not_called()


@pytest.mark.parametrize("bad", ["[]", "{}", "invalid", '[{"id":"x"},{"id":"x"}]'])
def test_bad_input(report: Path, post: Mock, bad: str) -> None:
    report.write_text(bad)
    assert run_ticket(["github", str(report), "x", "--repo", "org/demo"]) == 1
    post.assert_not_called()


@pytest.mark.parametrize(
    "site", ["demo.atlassian.net@other.example", "demo.atlassian.net/other", "localhost"]
)
def test_bad_site(report: Path, post: Mock, site: str) -> None:
    assert run_ticket(["jira", str(report), "vuln-0001", "--site", site, "--project", "SEC"]) == 1
    post.assert_not_called()


def test_missing_binary_never_uses_python_sender(
    report: Path, post: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    assert run_ticket(["github", str(report), "vuln-0001", "--repo", "org/demo"]) == 1
    post.assert_not_called()
