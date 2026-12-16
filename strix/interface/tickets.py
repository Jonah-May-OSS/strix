"""Validate CLI options and dispatch reviewed ticket operations to Rust."""

import argparse
from pathlib import Path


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
    return run_report([args.provider, *flags, "--", str(args.report.absolute()), args.finding_id])
