"""Pure input builders for Strix scan runs."""

from __future__ import annotations

import json
from typing import Any

from agents.model_settings import ModelSettings  # noqa: F401 - SDK settings factory

from strix import config
from strix.config.models import (  # noqa: F401 - native model capability checks
    is_known_openai_bare_model,
    model_supports_reasoning,
)
from strix.core.sessions import scrub_images_from_items, workspace_file_lines


_accepts_required_tool_choice = config.accepts_required_tool_choice


def _render_diff_scope(diff_scope: dict[str, Any]) -> list[str]:
    """Render pull-request diff-scope constraints as root-task lines."""
    if not diff_scope.get("active"):
        return []
    parts: list[str] = [
        "\n\nScope Constraints:",
        "- Pull request diff-scope mode is active. Prioritize changed files "
        "and use other files only for context.",
    ]
    for repo_scope in diff_scope.get("repos", []) or []:
        label = repo_scope.get("workspace_subdir") or repo_scope.get("source_path") or "repository"
        changed = repo_scope.get("analyzable_files_count", 0)
        deleted = repo_scope.get("deleted_files_count", 0)
        parts.append(f"- {label}: {changed} changed file(s) in primary scope")
        if deleted:
            parts.append(f"- {label}: {deleted} deleted file(s) are context-only")
    return parts


def _render_api_spec(details: dict[str, Any]) -> list[str]:
    """Render an API spec target as root-task lines.

    The spec itself is in the workspace, so the task points at the file and lets
    the agent read the contract rather than restating a parsed summary of it.
    """
    title = details.get("spec_title") or details.get("target_spec", "API")
    workspace_path = details.get("workspace_path", "")
    lines = [
        f"- {title} ({details.get('spec_format', 'api')} specification"
        + (f", available at: {workspace_path}" if workspace_path else "")
        + ")"
    ]
    if base_urls := details.get("base_urls") or []:
        lines.append("  - Base URL(s): " + ", ".join(base_urls))
    lines.append(
        "  - Read the specification and test every operation it declares, using "
        "its declared parameters, request bodies, and auth. Endpoints in the "
        "specification are in scope even when nothing links to them. Load the "
        "`api_spec_testing` skill for the methodology, or spawn a specialist "
        "with it."
    )
    return lines


_render_workspace_files = workspace_file_lines


def build_root_task(scan_config: dict[str, Any]) -> str:
    targets = scan_config.get("targets", []) or []
    diff_scope = scan_config.get("diff_scope") or {}
    user_instructions = scan_config.get("user_instructions", "") or ""

    sections: dict[str, list[str]] = {
        "Repositories": [],
        "Local Codebases": [],
        "URLs": [],
        "IP Addresses": [],
        "API Specifications": [],
    }

    for target in targets:
        ttype = target.get("type")
        details = target.get("details") or {}
        workspace_subdir = details.get("workspace_subdir")
        workspace_path = f"/workspace/{workspace_subdir}" if workspace_subdir else "/workspace"

        if ttype == "repository":
            url = details.get("target_repo", "")
            cloned = details.get("cloned_repo_path")
            sections["Repositories"].append(
                f"- {url} (available at: {workspace_path})" if cloned else f"- {url}",
            )
        elif ttype == "local_code":
            path = details.get("target_path", "unknown")
            sections["Local Codebases"].append(
                f"- {path} (available at: {workspace_path}; "
                "this is the user's real directory, mounted live and writable — "
                ".git/.agents/.codex are read-only)"
            )
        elif ttype == "web_application":
            sections["URLs"].append(f"- {details.get('target_url', '')}")
        elif ttype == "ip_address":
            sections["IP Addresses"].append(f"- {details.get('target_ip', '')}")
        elif ttype == "api_spec":
            sections["API Specifications"].extend(_render_api_spec(details))

    parts: list[str] = []
    for label, items in sections.items():
        if items:
            parts.append(f"\n\n{label}:")
            parts.extend(items)

    # A workspace mount is a directory to work in, not an asset to test. It is
    # listed apart from the targets so it never reads as scope.
    if workspace_mount := scan_config.get("workspace_mount") or "":
        subdir = scan_config.get("workspace_subdir") or ""
        workspace_path = f"/workspace/{subdir}" if subdir else "/workspace"
        parts.append("\n\nWorking Directory:")
        parts.append(
            f"- {workspace_mount} (available at: {workspace_path}; "
            "this is the user's real directory, mounted live and writable — "
            ".git/.agents/.codex are read-only)"
        )
        parts.append(
            "- No scan target was set. This directory is where you work, not a "
            "target to assess: the instructions below are the only source of "
            "truth for what to do."
        )
    # Whether anything above gave the run a scope. Workspace files never do, so
    # this is read before they are listed.
    has_scope = bool(parts)

    parts.extend(_render_workspace_files(scan_config))

    if not has_scope and user_instructions:
        # Neither a target nor a directory, but there is an instruction: the user
        # declined the mount, so the instruction is all there is. Say so, or the
        # agent goes looking for a scope that was never given.
        parts.append(
            "\n\nNo scan target and no working directory were provided. The "
            "instructions below are the only source of truth for what to do; "
            "work from them and from what you can reach yourself."
        )

    parts.extend(_render_diff_scope(diff_scope))

    task = " ".join(parts)
    if user_instructions:
        task = f"{task}\n\nSpecial instructions: {user_instructions}"
    return task


def build_scope_context(scan_config: dict[str, Any]) -> dict[str, Any]:
    authorized: list[dict[str, str]] = []
    value_keys = {
        "repository": "target_repo",
        "local_code": "target_path",
        "web_application": "target_url",
        "ip_address": "target_ip",
        "api_spec": "target_spec",
    }
    for target in scan_config.get("targets", []) or []:
        ttype = target.get("type", "unknown")
        details = target.get("details") or {}
        key = value_keys.get(ttype)
        value = details.get(key, "") if key is not None else target.get("original", "")

        workspace_subdir = details.get("workspace_subdir")
        workspace_path = f"/workspace/{workspace_subdir}" if workspace_subdir else ""
        authorized.append(
            {"type": ttype, "value": value, "workspace_path": workspace_path},
        )

        # An API spec authorizes the hosts it declares as in-scope web targets
        # so the agent can exercise every endpoint without expanding scope.
        if ttype == "api_spec":
            authorized.extend(
                {"type": "web_application", "value": base_url, "workspace_path": ""}
                for base_url in details.get("base_urls") or []
            )

    return {
        "scope_source": "user_scan_config",
        "authorized_targets": authorized,
    }


def build_scan_targets(scan_config: dict[str, Any]) -> list[str]:
    """One canonical string per authorized target.

    Agents refer to the target in whatever words they were handed, so anything
    keyed on a target the model types drifts apart across a run. This is the
    scan's own spelling, which target-keyed tools resolve against. A checkout is
    named by its workspace path rather than its remote URL, so the local tree —
    and its revision — is what gets inspected.
    """
    targets: list[str] = []
    for target in build_scope_context(scan_config)["authorized_targets"]:
        value = target["workspace_path"] or target["value"]
        if value and value not in targets:
            targets.append(value)
    return targets


make_model_settings = config.make_model_settings
_request_headers = config.request_headers
_prompt_cache_extra_args = config.prompt_cache_extra_args


_reasoning_settings = config.reasoning_settings


def child_initial_input(
    *,
    name: str,
    child_id: str,
    parent_id: str,
    task: str,
    parent_history: list[Any],
    finish_tool: str = "agent_finish",
) -> list[dict[str, Any]]:
    """Build the initial input for a child agent as a single user message.

    Collapsing the inherited-context block, the identity line, and the task into
    one ``{"role": "user"}`` message keeps providers that require strictly
    alternating roles (e.g. Perplexity, llama.cpp) from rejecting consecutive
    user messages.
    """
    parts: list[str] = []
    if parent_history:
        rendered = json.dumps(
            scrub_images_from_items(parent_history),
            ensure_ascii=False,
            default=str,
        )
        parts.append(
            "== Inherited context from parent (background only) ==\n"
            f"{rendered}\n"
            "== End of inherited context ==\n"
            "Use the above as background only; do not continue the "
            "parent's work. Your task follows.",
        )
    parts.append(
        f"You are agent {name} ({child_id}); your parent is {parent_id}. "
        f"Maintain your own identity. Call {finish_tool} when your task "
        "is complete.",
    )
    parts.append(task)
    return [{"role": "user", "content": "\n\n".join(parts)}]
