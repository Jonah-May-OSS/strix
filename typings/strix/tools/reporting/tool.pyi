from typing import Any

from agents import FunctionTool

from strix.report.metadata import (
    _VALID_CONFIDENCE as _VALID_CONFIDENCE,
)
from strix.report.metadata import (
    _VALID_FIX_EFFORT as _VALID_FIX_EFFORT,
)
from strix.report.metadata import (
    _build_dependency_evidence as _build_dependency_evidence,
)
from strix.report.metadata import (
    _build_dependency_metadata as _build_dependency_metadata,
)
from strix.report.metadata import (
    _calculate_cvss as _calculate_cvss,
)
from strix.report.metadata import (
    _collect_update_changes as _collect_update_changes,
)
from strix.report.metadata import (
    _dependency_severity as _dependency_severity,
)
from strix.report.metadata import (
    _do_delete as _do_delete,
)
from strix.report.metadata import (
    _do_get_report as _do_get_report,
)
from strix.report.metadata import (
    _do_list_reports as _do_list_reports,
)
from strix.report.metadata import (
    _do_update as _do_update,
)
from strix.report.metadata import (
    _extract_cve as _extract_cve,
)
from strix.report.metadata import (
    _extract_cwe as _extract_cwe,
)
from strix.report.metadata import (
    _finding_class_of as _finding_class_of,
)
from strix.report.metadata import (
    _normalize_code_locations as _normalize_code_locations,
)
from strix.report.metadata import (
    _normalize_http_exchange_ids as _normalize_http_exchange_ids,
)
from strix.report.metadata import (
    _rate_dependency_revision as _rate_dependency_revision,
)
from strix.report.metadata import (
    _resolve_dependency_rating as _resolve_dependency_rating,
)
from strix.report.metadata import (
    _validate_advisory_cvss as _validate_advisory_cvss,
)
from strix.report.metadata import (
    _validate_analysis_fields as _validate_analysis_fields,
)
from strix.report.metadata import (
    _validate_code_locations as _validate_code_locations,
)
from strix.report.metadata import (
    _validate_contextual_cvss as _validate_contextual_cvss,
)
from strix.report.metadata import (
    _validate_cve as _validate_cve,
)
from strix.report.metadata import (
    _validate_cvss_breakdown as _validate_cvss_breakdown,
)
from strix.report.metadata import (
    _validate_cwe as _validate_cwe,
)
from strix.report.metadata import (
    _validate_fix_verification as _validate_fix_verification,
)
from strix.report.metadata import (
    _validate_identifiers as _validate_identifiers,
)
from strix.report.metadata import (
    _validate_manifest_path as _validate_manifest_path,
)
from strix.report.metadata import (
    _validate_required_text as _validate_required_text,
)
from strix.report.metadata import (
    _with_warning as _with_warning,
)

async def _do_create(
    *,
    title: str,
    description: str,
    impact: str,
    target: str,
    technical_analysis: str,
    poc_description: str,
    poc_script_code: str,
    remediation_steps: str,
    evidence: str,
    assumptions: str,
    counterevidence: str,
    confidence: str,
    severity_change_conditions: str,
    fix_effort: str,
    cvss_breakdown: dict[str, str],
    endpoint: str | None,
    method: str | None,
    cve: str | None,
    cwe: str | None,
    code_locations: list[dict[str, Any]] | None,
    http_exchange_ids: list[str] | None = None,
    confidence_rationale: str | None = None,
    fix_verification: str | None = None,
    fix_pr_body: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...
async def _do_create_dependency(
    *,
    title: str,
    description: str,
    target: str,
    cve: str,
    package_name: str,
    installed_version: str,
    impact: str,
    remediation_steps: str,
    assumptions: str,
    package_ecosystem: str | None,
    fixed_version: str | None,
    cwe: str | None,
    advisory_cvss: float | None,
    technical_analysis: str | None,
    fix_effort: str,
    introduced_by: str | None = None,
    dependency_path: str | None = None,
    manifest_path: str | None = None,
    reachability: str | None = None,
    reachability_evidence: str | None = None,
    code_locations: list[dict[str, Any]] | None = None,
    fix_verification: str | None = None,
    contextual_cvss_breakdown: dict[str, str] | None = None,
    contextual_cvss_reasoning: str | None = None,
    agent_id: str | None = None,
    agent_name: str | None = None,
) -> dict[str, Any]: ...
async def _verify_http_exchange_ids(
    ctx: Any, raw: Any
) -> tuple[list[str] | None, list[str], str | None]: ...

create_vulnerability_report: FunctionTool
update_vulnerability_report: FunctionTool
delete_vulnerability_report: FunctionTool
create_dependency_report: FunctionTool
list_reports: FunctionTool
get_report: FunctionTool
