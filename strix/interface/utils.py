import ipaddress
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests
from rich.console import Console

from strix.interface import display, environment, git_metadata, terminal_text
from strix.telemetry import report_error  # noqa: F401 - native Docker diagnostics
from strix.utils.api_spec import detect_spec_format


_slugify_for_run_name = display._slugify_for_run_name
process_pull_line = display.process_pull_line
update_layer_status = display.update_layer_status


logger = logging.getLogger(__name__)


format_vulnerability_report = terminal_text.format_vulnerability_report
is_subscription_run = terminal_text.is_subscription_run
build_final_stats_text = terminal_text.build_final_stats_text
build_live_stats_text = terminal_text.build_live_stats_text


_derive_target_label_for_run_name = display._derive_target_label_for_run_name
generate_run_name = display.generate_run_name


DiffEntry = git_metadata.DiffEntry
RepoDiffScope = git_metadata.RepoDiffScope
DiffScopeResult = git_metadata.DiffScopeResult


_run_git_command = git_metadata._run_git_command
_run_git_command_raw = git_metadata._run_git_command_raw
_is_ci_environment = git_metadata._is_ci_environment
_is_pr_environment = git_metadata._is_pr_environment
_is_git_repo = git_metadata._is_git_repo
_is_repo_shallow = git_metadata._is_repo_shallow
_git_ref_exists = git_metadata._git_ref_exists
_resolve_origin_head_ref = git_metadata._resolve_origin_head_ref
_extract_branch_name = git_metadata._extract_branch_name
_extract_github_base_sha = git_metadata._extract_github_base_sha
_resolve_default_branch_name = git_metadata._resolve_default_branch_name
_resolve_base_ref = git_metadata._resolve_base_ref
_get_current_branch_name = git_metadata._get_current_branch_name
_parse_name_status_z = git_metadata._parse_name_status_z
_classify_diff_entries = git_metadata._classify_diff_entries


_truncate_file_list = git_metadata._truncate_file_list


build_diff_scope_instruction = git_metadata.build_diff_scope_instruction
_should_activate_auto_scope = git_metadata._should_activate_auto_scope
_resolve_repo_diff_scope = git_metadata._resolve_repo_diff_scope
resolve_diff_scope_context = git_metadata.resolve_diff_scope_context


def _is_http_git_repo(url: str) -> bool:
    check_url = f"{url.rstrip('/')}/info/refs?service=git-upload-pack"
    try:
        with requests.get(check_url, headers={"User-Agent": "git/2.43.0"}, timeout=10) as resp:
            if resp.status_code >= 400:
                return resp.status_code == 401
            return "x-git-upload-pack-advertisement" in resp.headers.get("Content-Type", "")
    except (requests.RequestException, ValueError):
        return False


def infer_target_type(target: str) -> tuple[str, dict[str, str]]:  # noqa: PLR0911
    if not target or not isinstance(target, str):
        raise ValueError("Target must be a non-empty string")

    target = target.strip()

    if target.startswith("git@"):
        return "repository", {"target_repo": target}

    if target.startswith("git://"):
        return "repository", {"target_repo": target}

    parsed = urlparse(target)
    if parsed.scheme == "postman":
        collection_uid = f"{parsed.netloc}{parsed.path}".strip("/")
        if not collection_uid:
            raise ValueError(
                f"Missing Postman collection id in '{target}' (expected postman://<collection-uid>)"
            )
        details = {
            "target_spec": target,
            "spec_format": "postman",
            "source": "postman_api",
            "collection_uid": collection_uid,
        }
        query = parse_qs(parsed.query)
        env_uid = (query.get("env") or query.get("environment") or [""])[0].strip()
        if env_uid:
            details["environment_uid"] = env_uid
        return "api_spec", details

    if parsed.scheme in ("http", "https"):
        if parsed.username or parsed.password:
            return "repository", {"target_repo": target}
        if parsed.path.rstrip("/").endswith(".git"):
            return "repository", {"target_repo": target}
        if parsed.query or parsed.fragment:
            return "web_application", {"target_url": target}
        path_segments = [s for s in parsed.path.split("/") if s]
        if len(path_segments) >= 2 and _is_http_git_repo(target):
            return "repository", {"target_repo": target}
        return "web_application", {"target_url": target}

    try:
        ip_obj = ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        return "ip_address", {"target_ip": str(ip_obj)}

    path = Path(target).expanduser()
    try:
        if path.exists():
            if path.is_dir():
                check_mountable_dir(path)
                return "local_code", {"target_path": str(path.resolve())}
            spec_format = detect_spec_format(path)
            if spec_format is not None:
                return "api_spec", {
                    "target_spec": str(path.resolve()),
                    "spec_format": spec_format,
                }
            raise ValueError(f"Path exists but is not a directory: {target}")
    except (OSError, RuntimeError) as e:
        raise ValueError(f"Invalid path: {target} - {e!s}") from e

    if target.endswith(".git"):
        return "repository", {"target_repo": target}

    if "/" in target:
        host_part, _, path_part = target.partition("/")
        if "." in host_part and not host_part.startswith(".") and path_part:
            full_url = f"https://{target}"
            if _is_http_git_repo(full_url):
                return "repository", {"target_repo": full_url}
            return "web_application", {"target_url": full_url}

    if "." in target and "/" not in target and not target.startswith("."):
        parts = target.split(".")
        if len(parts) >= 2 and all(p and p.strip() for p in parts):
            return "web_application", {"target_url": f"https://{target}"}

    raise ValueError(
        f"Invalid target: {target}\n"
        "Target must be one of:\n"
        "- A valid URL (http:// or https://)\n"
        "- A Git repository URL (https://host/org/repo or git@host:org/repo.git)\n"
        "- A local directory path\n"
        "- An API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection)\n"
        "- A Postman collection by id (postman://<collection-uid>[?env=<environment-uid>], "
        "needs POSTMAN_API_KEY)\n"
        "- A domain name (e.g., example.com)\n"
        "- An IP address (e.g., 192.168.1.10)"
    )


read_target_list_file = environment.read_target_list_file
sanitize_name = environment.sanitize_name
derive_repo_base_name = environment.derive_repo_base_name
derive_local_base_name = environment.derive_local_base_name
assign_workspace_subdirs = environment.assign_workspace_subdirs
is_whitebox_scan = environment.is_whitebox_scan
collect_local_sources = environment.collect_local_sources
dedupe_local_targets = environment.dedupe_local_targets


_is_within = environment._is_within
check_mountable_dir = environment.check_mountable_dir


def _is_localhost_host(host: str) -> bool:
    host_lower = host.lower().strip("[]")

    if host_lower in ("localhost", "0.0.0.0", "::1"):  # nosec B104
        return True

    try:
        ip = ipaddress.ip_address(host_lower)
        if isinstance(ip, ipaddress.IPv4Address):
            return ip.is_loopback  # 127.0.0.0/8
        if isinstance(ip, ipaddress.IPv6Address):
            return ip.is_loopback  # ::1
    except ValueError:
        pass

    return False


def rewrite_localhost_targets(targets_info: list[dict[str, Any]], host_gateway: str) -> None:
    from yarl import URL

    for target_info in targets_info:
        target_type = target_info.get("type")
        details = target_info.get("details", {})

        if target_type == "web_application":
            target_url = details.get("target_url", "")
            try:
                url = URL(target_url)
            except (ValueError, TypeError):
                continue

            if url.host and _is_localhost_host(url.host):
                details["target_url"] = str(url.with_host(host_gateway))

        elif target_type == "ip_address":
            target_ip = details.get("target_ip", "")
            if target_ip and _is_localhost_host(target_ip):
                details["target_ip"] = host_gateway


API_SPEC_WORKSPACE_SUBDIR = environment.API_SPEC_WORKSPACE_SUBDIR
write_fetched_collection = environment.write_fetched_collection
stage_api_specs = environment.stage_api_specs


def clone_repository(repo_url: str, run_name: str, dest_name: str | None = None) -> str:
    console = Console()

    git_executable = shutil.which("git")
    if git_executable is None:
        raise FileNotFoundError("Git executable not found in PATH")

    temp_dir = Path(tempfile.gettempdir()) / "strix_repos" / run_name
    temp_dir.mkdir(parents=True, exist_ok=True)

    if dest_name:
        repo_name = dest_name
    else:
        repo_name = Path(repo_url).stem if repo_url.endswith(".git") else Path(repo_url).name

    clone_path = temp_dir / repo_name

    if clone_path.exists():
        shutil.rmtree(clone_path)

    try:
        with console.status(f"[bold cyan]Cloning repository {repo_url}...", spinner="dots"):
            subprocess.run(  # noqa: S603
                [
                    git_executable,
                    "clone",
                    repo_url,
                    str(clone_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )

        return str(clone_path.absolute())

    except subprocess.CalledProcessError as e:
        detail = e.stderr if hasattr(e, "stderr") and e.stderr else str(e)
        raise ValueError(f"Could not clone repository {repo_url}: {detail}") from e
    except FileNotFoundError as e:
        raise ValueError(
            "Git is not installed or not available in PATH. "
            "Please install Git to clone repositories."
        ) from e


check_docker_connection = environment.check_docker_connection
image_exists = environment.image_exists
validate_config_file = display.validate_config_file


_workspace_file_dest = environment._workspace_file_dest
resolve_workspace_files = environment.resolve_workspace_files
read_workspace_files = environment.read_workspace_files
