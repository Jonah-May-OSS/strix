"""Command-line argument parsing for the ``strix`` scan entrypoint."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import cast

from strix.config import apply_config_override  # noqa: F401 - native profile selection
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir  # noqa: F401
from strix.interface import display, environment
from strix.interface.resume_picker import list_run_summaries  # noqa: F401
from strix.interface.scan_setup import attach_workspace_mount, build_targets_info
from strix.interface.update_check import self_update  # noqa: F401 - native option callback
from strix.interface.utils import (
    collect_local_sources,
    resolve_workspace_files,
    validate_config_file,  # noqa: F401 - native profile selection
)
from strix.skills import SKILLS_DIR_ENV, env_skill_dirs, validate_requested_skills


get_version = display.get_version
resume_run_list_message = display.resume_run_list_message


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")


_positive_budget = display._positive_budget
_positive_int = display._positive_int


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strix Multi-Agent Cybersecurity Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  strix --target https://example.com

  # GitHub repository analysis
  strix --target https://github.com/user/repo
  strix --target git@github.com:user/repo.git

  # Local code analysis
  strix --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  strix --target ./openapi.yaml --target https://api.example.com
  strix --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  strix --target postman://<collection-uuid> --target https://api.example.com
  strix --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  strix --target example.com

  # IP address penetration test
  strix --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  strix --target https://github.com/user/repo --target https://example.com
  strix --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  strix --target-list ./targets.txt

  # Custom instructions (inline)
  strix --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  strix --target example.com --instruction-file ./instructions.txt
  strix --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  strix --target ./my-project --workspace-file ./wordlist.txt
  strix --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Strix Cloud:
  strix cloud login
  strix cloud scans start --source . --yes --wait
  strix cloud                      # list every cloud resource

  Run a pentest in Strix Cloud     https://app.strix.ai
  Try Strix Enterprise             https://strix.ai/demo
        """,
    )

    display.add_version_options(parser)

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "--skills",
        type=str,
        metavar="NAMES",
        help="Comma-separated skills to load into the root agent before the scan starts "
        "(for example '--skills idor,mass_assignment,custom/my_method'). Use the bare name "
        "or '<category>/<name>'. Unknown names stop the run and list the available skills.",
    )

    parser.add_argument(
        "--skills-dir",
        dest="skills_dir",
        action="append",
        metavar="PATH",
        help="Directory with extra skills, in the same '<category>/<name>.md' layout as the "
        "built-in set. Repeat the option for more directories. A skill with the same path as "
        f"a built-in skill replaces it. Also read from the {SKILLS_DIR_ENV} environment variable.",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). Strix copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    display.add_output_options(parser)

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    display.add_config_option(parser)

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.strix/mcp-servers.json.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    display.add_budget_options(parser, DEFAULT_MAX_TURNS)

    display.add_resume_option(parser)
    args = display.parse_startup(parser)

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["STRIX_MCP_CONFIG"] = str(mcp_config_path)

    # The skill registry reads this env var on every lookup, so writing the flag
    # into it (ahead of any entries the user already set) is enough to register.
    if args.skills_dir:
        skill_dirs: list[str] = []
        for raw in args.skills_dir:
            skills_dir = Path(raw).expanduser()
            if not skills_dir.is_dir():
                parser.error(f"--skills-dir directory not found: {raw}")
            skill_dirs.append(str(skills_dir))
        skill_dirs.extend(str(d) for d in env_skill_dirs() if str(d) not in skill_dirs)
        os.environ[SKILLS_DIR_ENV] = os.pathsep.join(skill_dirs)

    args.skills = parse_skill_names(args.skills)
    if args.skills and (skills_error := validate_requested_skills(args.skills, max_skills=None)):
        parser.error(f"--skills: {skills_error}")

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["STRIX_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["STRIX_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    display.validate_output_options(parser, args)

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if display.wants_resume_picker(parser, args):
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))

    return args


terminal_attached = display.terminal_attached
parse_skill_names = display.parse_skill_names


class ResumeError(ValueError):
    """A prior run cannot be resumed as recorded; the message names why."""


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    run_dir = run_dir_for(args.resume)
    state = environment.read_saved_run(args.resume, run_dir)
    args.targets_info = state.get("targets_info") or []
    workspace_mount = state.get("workspace_mount") or None

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not args.skills:
        stored_skills = cast("list[str]", state.get("skills") or [])
        args.skills = [str(name) for name in stored_skills if str(name).strip()]
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    environment.validate_saved_workspace(args, state)
    if workspace_mount:
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
    environment.require_snapshot(args.resume, runtime_state_dir(run_dir))
