from typing import Any

from strix.interface import display, environment, git_metadata, terminal_text
from strix.telemetry import report_error as report_error

_derive_target_label_for_run_name = display._derive_target_label_for_run_name
_slugify_for_run_name = display._slugify_for_run_name
generate_run_name = display.generate_run_name
process_pull_line = display.process_pull_line
update_layer_status = display.update_layer_status
validate_config_file = display.validate_config_file
API_SPEC_WORKSPACE_SUBDIR = environment.API_SPEC_WORKSPACE_SUBDIR
_is_within = environment._is_within
_workspace_file_dest = environment._workspace_file_dest
assign_workspace_subdirs = environment.assign_workspace_subdirs
check_docker_connection = environment.check_docker_connection
check_mountable_dir = environment.check_mountable_dir
collect_local_sources = environment.collect_local_sources
dedupe_local_targets = environment.dedupe_local_targets
derive_local_base_name = environment.derive_local_base_name
derive_repo_base_name = environment.derive_repo_base_name
image_exists = environment.image_exists
is_whitebox_scan = environment.is_whitebox_scan
read_target_list_file = environment.read_target_list_file
read_workspace_files = environment.read_workspace_files
resolve_workspace_files = environment.resolve_workspace_files
sanitize_name = environment.sanitize_name
stage_api_specs = environment.stage_api_specs
write_fetched_collection = environment.write_fetched_collection
DiffEntry = git_metadata.DiffEntry
DiffScopeResult = git_metadata.DiffScopeResult
RepoDiffScope = git_metadata.RepoDiffScope
_classify_diff_entries = git_metadata._classify_diff_entries
_extract_branch_name = git_metadata._extract_branch_name
_extract_github_base_sha = git_metadata._extract_github_base_sha
_get_current_branch_name = git_metadata._get_current_branch_name
_git_ref_exists = git_metadata._git_ref_exists
_is_ci_environment = git_metadata._is_ci_environment
_is_git_repo = git_metadata._is_git_repo
_is_pr_environment = git_metadata._is_pr_environment
_is_repo_shallow = git_metadata._is_repo_shallow
_parse_name_status_z = git_metadata._parse_name_status_z
_resolve_base_ref = git_metadata._resolve_base_ref
_resolve_default_branch_name = git_metadata._resolve_default_branch_name
_resolve_origin_head_ref = git_metadata._resolve_origin_head_ref
_resolve_repo_diff_scope = git_metadata._resolve_repo_diff_scope
_run_git_command = git_metadata._run_git_command
_run_git_command_raw = git_metadata._run_git_command_raw
_should_activate_auto_scope = git_metadata._should_activate_auto_scope
_truncate_file_list = git_metadata._truncate_file_list
build_diff_scope_instruction = git_metadata.build_diff_scope_instruction
resolve_diff_scope_context = git_metadata.resolve_diff_scope_context
build_final_stats_text = terminal_text.build_final_stats_text
build_live_stats_text = terminal_text.build_live_stats_text
format_vulnerability_report = terminal_text.format_vulnerability_report
is_subscription_run = terminal_text.is_subscription_run

def _is_http_git_repo(url: str) -> bool: ...
def infer_target_type(target: str) -> tuple[str, dict[str, str]]: ...
def _is_localhost_host(host: str) -> bool: ...
def rewrite_localhost_targets(targets_info: list[dict[str, Any]], host_gateway: str) -> None: ...
def clone_repository(repo_url: str, run_name: str, dest_name: str | None = None) -> str: ...
