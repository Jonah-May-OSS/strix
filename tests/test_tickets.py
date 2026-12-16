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
    # Exercise the legacy source-only client without launching a real sender.
    monkeypatch.setenv("STRIX_REPORT_BIN", "disabled")
    mock = Mock()
    monkeypatch.setattr(requests, "post", mock)
    for key in ("GITHUB_TOKEN", "JIRA_EMAIL", "JIRA_API_TOKEN", "STRIX_REQUIRE_PQC"):
        monkeypatch.delenv(key, raising=False)
    return mock


def preview(
    args: list[str], capsys: pytest.CaptureFixture[str], post: Mock
) -> tuple[dict[str, Any], str]:
    assert run_ticket(args) == 0
    post.assert_not_called()
    output = capsys.readouterr()
    assert "OMIT_" not in output.out
    return json.loads(output.out), output.err.split()[-1]


def test_github(
    report: Path, capsys: pytest.CaptureFixture[str], post: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = ["github", str(report.parent), "vuln-0001", "--repo", "org/demo"]
    draft, digest = preview(args, capsys, post)
    assert draft["url"] == "https://api.github.com/repos/org/demo/issues"
    assert "\n    ![image]" in draft["payload"]["body"]
    assert "Upgrade\n    Verify" in draft["payload"]["body"]
    monkeypatch.setenv("GITHUB_TOKEN", "example")
    post.return_value.status_code = 201
    post.return_value.json.return_value = {"number": 42}
    assert run_ticket([*args, "--submit", digest]) == 0
    assert capsys.readouterr().out.strip() == "https://github.com/org/demo/issues/42"
    post.assert_called_once()
    assert post.call_args.args == (draft["url"],)
    assert post.call_args.kwargs["headers"]["Authorization"] == "Bearer example"
    assert post.call_args.kwargs["json"] == draft["payload"]
    assert post.call_args.kwargs["allow_redirects"] is False


def test_jira(
    report: Path, capsys: pytest.CaptureFixture[str], post: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    draft, digest = preview(args, capsys, post)
    assert draft["url"] == "https://demo.atlassian.net/rest/api/3/issue"
    fields = draft["payload"]["fields"]
    assert fields["project"] == {"key": "SEC"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert fields["description"]["type"] == "doc"
    assert fields["description"]["version"] == 1
    monkeypatch.setenv("JIRA_EMAIL", "demo@example.org")
    monkeypatch.setenv("JIRA_API_TOKEN", "example")
    post.return_value.status_code = 201
    post.return_value.json.return_value = {"key": "SEC-12"}
    assert run_ticket([*args, "--submit", digest]) == 0
    assert capsys.readouterr().out.strip() == "https://demo.atlassian.net/browse/SEC-12"
    assert post.call_args.kwargs["auth"] == ("demo@example.org", "example")
    assert post.call_args.kwargs["json"] == draft["payload"]


def test_changed_preview_and_missing_credentials(
    report: Path, capsys: pytest.CaptureFixture[str], post: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = ["github", str(report), "vuln-0001", "--repo", "org/demo"]
    _, digest = preview(args, capsys, post)
    submit = ["--submit", digest]
    assert run_ticket(args + submit) == 1
    monkeypatch.setenv("GITHUB_TOKEN", "example")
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


@pytest.mark.parametrize("status", [302, 403, 422, 500, 201, None])
def test_submit_failure(
    report: Path,
    capsys: pytest.CaptureFixture[str],
    post: Mock,
    monkeypatch: pytest.MonkeyPatch,
    status: int | None,
) -> None:
    args = ["github", str(report), "vuln-0001", "--repo", "org/demo"]
    _, digest = preview(args, capsys, post)
    monkeypatch.setenv("GITHUB_TOKEN", "example")
    if status:
        post.return_value.status_code = status
        post.return_value.json.return_value = {}
    else:
        post.side_effect = requests.Timeout("private details")
    assert run_ticket([*args, "--submit", digest]) == 1
    post.assert_called_once()
    assert "private details" not in capsys.readouterr().err
