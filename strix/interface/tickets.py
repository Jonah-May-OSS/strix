"""Preview and submit one local report finding without loading the live UI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


def _finding(path: Path, finding_id: str) -> dict[str, Any]:
    if path.is_dir():
        path /= "vulnerabilities.json"
    rows = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(rows, list):
        raise TypeError("Expected a vulnerabilities.json array")
    matches = [r for r in rows if isinstance(r, dict) and r.get("id") == finding_id]
    if len(matches) != 1:
        raise ValueError("Expected exactly one matching finding ID")
    return matches[0]


def _text(value: object) -> str:
    if isinstance(value, list):
        return "\n".join(_text(item) for item in value)
    if not isinstance(value, (str, int, float)):
        return ""
    return "".join(c for c in str(value) if c.isprintable() or c == "\n").strip()


def _payload(args: argparse.Namespace, row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    title = " ".join(_text(row.get("title")).split())
    if not title:
        raise ValueError("Finding has no title")
    title = title[:240]
    sections = []
    for key, label in (
        ("id", "Finding ID"),
        ("severity", "Severity"),
        ("cvss", "CVSS"),
        ("description", "Description"),
        ("impact", "Impact"),
        ("remediation_steps", "Remediation"),
    ):
        value = _text(row.get(key))
        if value:
            sections.append((label, value))

    if args.provider == "github":
        valid = re.fullmatch(r"[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+", args.repo)
        if not valid or args.repo.split("/")[1] in {".", ".."}:
            raise ValueError("Expected --repo OWNER/REPOSITORY")
        # Indented code blocks keep report text from embedding images or tagging people.
        body = "\n\n".join(
            f"**{label}**\n\n    " + value.replace("\n", "\n    ") for label, value in sections
        )
        return f"https://api.github.com/repos/{args.repo}/issues", {"title": title, "body": body}

    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*\.atlassian\.net", args.site):
        raise ValueError("Expected --site NAME.atlassian.net")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", args.project):
        raise ValueError("Expected a Jira project key such as SEC")
    paragraphs = [
        {"type": "paragraph", "content": [{"type": "text", "text": f"{label}: {value}"}]}
        for label, value in sections
    ]
    fields = {
        "project": {"key": args.project},
        "issuetype": {"name": args.issue_type},
        "summary": title,
        "description": {"type": "doc", "version": 1, "content": paragraphs},
    }
    return f"https://{args.site}/rest/api/3/issue", {"fields": fields}


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"Set {name} to submit")
    return value


def _submit(provider: str, url: str, payload: dict[str, Any]) -> str:
    import requests  # noqa: PLC0415 - offline previews need only the standard library

    from strix.interface.report_tls import post_report  # noqa: PLC0415 - keep previews offline

    headers = {"Accept": "application/json"}
    auth = None
    if provider == "github":
        headers["Authorization"] = "Bearer " + _required("GITHUB_TOKEN")
    else:
        auth = (_required("JIRA_EMAIL"), _required("JIRA_API_TOKEN"))
    try:
        response = post_report(
            url, headers=headers, auth=auth, json=payload, timeout=(5, 30), allow_redirects=False
        )
    except requests.RequestException as exc:
        raise ValueError("Submission outcome unknown. Check the tracker before retrying.") from exc
    if response.status_code != 201:
        raise ValueError(f"Tracker returned HTTP {response.status_code}. Check before retrying.")
    try:
        data = response.json()
    except ValueError as exc:
        raise ValueError("Created, but no readable receipt. Check the tracker.") from exc
    field = "number" if provider == "github" else "key"
    receipt = data.get(field) if isinstance(data, dict) else None
    if provider == "github" and isinstance(receipt, int):
        return url.replace("api.github.com/repos/", "github.com/") + f"/{receipt}"
    if provider == "jira" and isinstance(receipt, str) and re.fullmatch(r"[A-Z0-9_]+-\d+", receipt):
        return url.removesuffix("/rest/api/3/issue") + f"/browse/{receipt}"
    raise ValueError("Created, but missing a valid issue ID. Check the tracker.")


def run_ticket(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="strix ticket", description=__doc__)
    providers = parser.add_subparsers(dest="provider", required=True)
    github = providers.add_parser("github", help="Create a GitHub.com issue")
    github.add_argument("--repo", required=True, metavar="OWNER/REPO")
    jira = providers.add_parser("jira", help="Create a Jira Cloud issue")
    jira.add_argument("--site", required=True, metavar="NAME.atlassian.net")
    jira.add_argument("--project", required=True, metavar="KEY")
    jira.add_argument("--issue-type", default="Task")
    for provider in (github, jira):
        provider.add_argument("report", type=Path, help="Run directory or vulnerabilities.json")
        provider.add_argument("finding_id", help="Exact finding ID")
        provider.add_argument("--submit", metavar="SHA256", help="Send the reviewed preview")
    args = parser.parse_args(argv)
    from strix.interface.viewer.native import executable  # noqa: PLC0415

    if executable("strix-report", "STRIX_REPORT_BIN") is not None:
        from strix.interface.entrypoint import run_report  # noqa: PLC0415

        # Keep argparse's destination requirements. Forward the parsed fields so
        # a finding ID or filename cannot introduce a different CLI operation.
        flags = (
            ["--repo", args.repo]
            if args.provider == "github"
            else ["--site", args.site, "--project", args.project, "--issue-type", args.issue_type]
        )
        if args.submit is not None:
            flags.extend(["--submit", args.submit])
        return run_report(
            [args.provider, *flags, "--", str(args.report.absolute()), args.finding_id]
        )
    try:
        url, payload = _payload(args, _finding(args.report, args.finding_id))
        preview = json.dumps({"url": url, "payload": payload}, sort_keys=True, indent=2)
        digest = hashlib.sha256(preview.encode()).hexdigest()
        if args.submit is None:
            sys.stdout.write(f"{preview}\n")
            sys.stderr.write(
                f"Check visibility and sensitive details. To send, repeat with --submit {digest}\n"
            )
            return 0
        if args.submit != digest:
            sys.stderr.write(
                "Preview mismatch. Review the current payload and destination again.\n"
            )
            return 1
        sys.stdout.write(_submit(args.provider, url, payload) + "\n")
    except (TypeError, ValueError, OSError) as exc:
        sys.stderr.write(f"Ticket error: {exc}\n")
        return 1
    return 0
