from collections.abc import Callable
from typing import Any

from agents import FunctionTool

def report_tool(name: str, dispatch: Callable[..., Any]) -> FunctionTool: ...
def coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]: ...
def finish_report(
    *,
    parent_id: str | None,
    agent_graph: dict[str, Any],
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
) -> dict[str, Any]: ...

_VALID_CONFIDENCE: frozenset[str]
_VALID_FIX_EFFORT: frozenset[str]

def _build_dependency_evidence(
    *,
    cve: str,
    package_name: str,
    installed_version: str,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
) -> str: ...
def _build_dependency_metadata(
    *,
    package_name: str,
    installed_version: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    introduced_by: str | None,
    dependency_path: str | None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    advisory_cvss: float | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_score: float | None = None,
    contextual_cvss_vector: str | None = None,
    contextual_cvss_reasoning: str | None = None,
) -> dict[str, Any]: ...
def _calculate_cvss(breakdown: dict[str, str]) -> tuple[float, str, str]: ...
def _collect_update_changes(fields: dict[str, Any]) -> tuple[dict[str, Any], list[str]]: ...
def _dependency_severity(advisory_cvss: float | None) -> tuple[float, str]: ...
def _do_get_report(report_id: str, caller_agent_id: str | None = None) -> dict[str, Any]: ...
def _do_list_reports(
    *,
    severity: str | None,
    finding_class: str | None,
    target: str | None,
    search: str | None,
    include_details: bool,
    caller_agent_id: str | None = None,
) -> dict[str, Any]: ...
def _extract_cve(cve: str) -> str: ...
def _extract_cwe(cwe: str) -> str: ...
def _finding_class_of(report: dict[str, Any]) -> str: ...
def _normalize_code_locations(raw: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None: ...
def _normalize_http_exchange_ids(raw: Any) -> tuple[list[str] | None, list[str]]: ...
def _rate_dependency_revision(
    report_id: str, matched: dict[str, Any], changes: dict[str, Any]
) -> dict[str, Any] | None: ...
def _resolve_dependency_rating(
    advisory_cvss: float | None, contextual_cvss_breakdown: dict[str, str] | None
) -> tuple[float | None, str, float | None, str | None]: ...
def _validate_advisory_cvss(advisory_cvss: float | None) -> str | None: ...
def _validate_analysis_fields(
    *,
    counterevidence: str,
    confidence: str,
    confidence_rationale: str | None,
    severity_change_conditions: str,
) -> list[str]: ...
def _validate_code_locations(locations: list[dict[str, Any]]) -> list[str]: ...
def _validate_contextual_cvss(
    breakdown: dict[str, str] | None, reasoning: str | None
) -> list[str]: ...
def _validate_cve(cve: str) -> str | None: ...
def _validate_cvss_breakdown(breakdown: Any) -> list[str]: ...
def _validate_cwe(cwe: str) -> str | None: ...
def _validate_file_path(path: str) -> str | None: ...
def _validate_fix_verification(
    locations: list[dict[str, Any]] | None, fix_verification: str | None
) -> list[str]: ...
def _validate_identifiers(
    cve: str | None, cwe: str | None
) -> tuple[str | None, str | None, list[str]]: ...
def _validate_manifest_path(manifest_path: str | None) -> str | None: ...
def _with_warning(result: dict[str, Any], warning: str | None) -> dict[str, Any]: ...
def _do_update(
    *,
    report_id: str,
    update_reason: str,
    fields: dict[str, Any],
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...
def _do_delete(
    *,
    report_id: str,
    delete_reason: str,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...

type _Prepared = tuple[dict[str, Any], dict[str, Any], list[str]]

def creation_arguments(params: dict[str, Any], /, *, dependency: bool) -> dict[str, Any]: ...
def revision_arguments(params: dict[str, Any], /) -> dict[str, Any]: ...
def stored_receipt(record: dict[str, Any], report_id: object) -> dict[str, Any]: ...
def prepare_finding(fields: dict[str, Any]) -> _Prepared: ...
def prepare_dependency(fields: dict[str, Any]) -> _Prepared: ...
def _validate_required_text(fields: dict[str, str]) -> list[str]: ...
def creation_receipt(
    record: dict[str, Any], report_id: str | None, persisted: bool
) -> dict[str, Any]: ...
def duplicate_receipt(
    verdict: dict[str, Any], existing: list[dict[str, Any]], dependency: bool
) -> dict[str, Any]: ...
def save_narrative(
    *,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
    coverage: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]: ...
def saved_report(
    name: str,
    data: dict[str, Any],
    agent_id: str | None,
    agent_name: str | None,
    warning: str | None,
) -> dict[str, Any]: ...
