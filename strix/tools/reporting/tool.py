"""Reporting tools — file vuln findings (with dedup + CVSS) and read them back.

``create_vulnerability_report`` / ``create_dependency_report`` file findings;
``list_reports`` / ``get_report`` let any agent (notably the root orchestrator)
review what's been filed so far across the whole scan.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper

from strix import storage
from strix.report import metadata
from strix.tools.proxy.tools import existing_request_ids


if TYPE_CHECKING:
    from strix.report.state import ReportState


logger = logging.getLogger(__name__)


_VALID_CONFIDENCE = metadata._VALID_CONFIDENCE
_VALID_FIX_EFFORT = metadata._VALID_FIX_EFFORT
_build_dependency_evidence = metadata._build_dependency_evidence
_build_dependency_metadata = metadata._build_dependency_metadata
_calculate_cvss = metadata._calculate_cvss
_collect_update_changes = metadata._collect_update_changes
_dependency_severity = metadata._dependency_severity
_do_get_report = metadata._do_get_report
_do_list_reports = metadata._do_list_reports
_extract_cve = metadata._extract_cve
_extract_cwe = metadata._extract_cwe
_finding_class_of = metadata._finding_class_of
_normalize_code_locations = metadata._normalize_code_locations
_normalize_http_exchange_ids = metadata._normalize_http_exchange_ids
_rate_dependency_revision = metadata._rate_dependency_revision
_resolve_dependency_rating = metadata._resolve_dependency_rating
_validate_advisory_cvss = metadata._validate_advisory_cvss
_validate_analysis_fields = metadata._validate_analysis_fields
_validate_code_locations = metadata._validate_code_locations
_validate_contextual_cvss = metadata._validate_contextual_cvss
_validate_cve = metadata._validate_cve
_validate_cvss_breakdown = metadata._validate_cvss_breakdown
_validate_cwe = metadata._validate_cwe
_validate_fix_verification = metadata._validate_fix_verification
_validate_identifiers = metadata._validate_identifiers
_validate_manifest_path = metadata._validate_manifest_path
_with_warning = metadata._with_warning

_validate_required_text = metadata._validate_required_text


_HTTP_EXCHANGE_UNVERIFIED_WARNING = (
    "http_exchange_ids were stored without verification because the proxy project did "
    "not respond in time. Ids that do not exist in the project will not render as evidence."
)


async def _verify_http_exchange_ids(
    ctx: RunContextWrapper,
    raw: Any,
) -> tuple[list[str] | None, list[str], str | None]:
    """Verify proxy exchange IDs against the current Caido project.

    IDs the project does not know are rejected. When the proxy itself cannot be
    queried the IDs are kept and a warning is returned instead: a slow or
    unreachable proxy must never strip evidence from a finding, and consumers
    resolve each id against the recorded traffic before rendering it.
    """
    request_ids, errors = _normalize_http_exchange_ids(raw)
    if request_ids is None or errors or not request_ids:
        return request_ids, errors, None

    try:
        existing_ids = await existing_request_ids(ctx, request_ids)
    except Exception:  # noqa: BLE001
        logger.warning(
            "Could not verify HTTP exchange IDs against the current Caido project",
            exc_info=True,
        )
        return request_ids, [], _HTTP_EXCHANGE_UNVERIFIED_WARNING

    missing_ids = [request_id for request_id in request_ids if request_id not in existing_ids]
    if missing_ids:
        return (
            None,
            [
                "http_exchange_ids do not exist in the current proxy project: "
                + ", ".join(missing_ids)
            ],
            None,
        )
    return request_ids, [], None


_do_update = metadata._do_update
_do_delete = metadata._do_delete


async def _check_duplicate_of_filed(
    report_state: ReportState, candidate: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The duplicate verdict against every filed report, and those reports.

    Reports filed while a check ran are checked too. The caller must insert
    before its next ``await``, or two agents filing the same finding at once
    could both pass.
    """
    from strix.report.dedupe import check_duplicate

    checked: set[Any] = set()
    dedupe: dict[str, Any] = {}
    while True:
        existing = report_state.get_existing_vulnerabilities()
        unchecked = [r for r in existing if r.get("id") not in checked]
        if not unchecked:
            return dedupe, existing
        dedupe = await check_duplicate(candidate, unchecked)
        if dedupe.get("is_duplicate"):
            return dedupe, existing
        checked.update(r.get("id") for r in unchecked)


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
) -> dict[str, Any]:
    return await _persist_finding(*metadata.prepare_finding(locals()))


async def _persist_finding(
    candidate: dict[str, Any], record: dict[str, Any], errors: list[str]
) -> dict[str, Any]:
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}
    dependency = "dependency_metadata" in record
    kind = "dependency" if dependency else "vulnerability"
    try:
        from strix.report.state import get_global_report_state

        state = get_global_report_state()
        if state is None:
            logger.warning("No global report state; %s report not persisted", kind)
            return metadata.creation_receipt(record, None, persisted=False)

        verdict, existing = await _check_duplicate_of_filed(state, candidate)
        if verdict.get("is_duplicate"):
            return metadata.duplicate_receipt(verdict, existing, dependency=dependency)
        # No intervening await between the last comparison and insertion.
        report_id = state.add_vulnerability_report(**record)
    except Exception as e:
        logger.exception("create_%s_report persistence failed", kind)
        return {
            "success": False,
            "error": (
                f"Failed to create {kind} report: {e!s}. The finding was not stored; file it again."
            ),
        }

    return metadata.stored_receipt(record, report_id)


_caller_identity = storage.record_author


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
) -> dict[str, Any]:
    return await _persist_finding(*metadata.prepare_dependency(locals()))


async def _dispatch(name: str, ctx: RunContextWrapper, data: dict[str, Any]) -> str:
    result = await _report_result(name, ctx, data)
    return json.dumps(result, ensure_ascii=False, default=str)


async def _report_result(name: str, ctx: RunContextWrapper, data: dict[str, Any]) -> dict[str, Any]:
    warning = None
    if name in {"create_vulnerability_report", "update_vulnerability_report"}:
        ids, errors, warning = await _verify_http_exchange_ids(ctx, data["http_exchange_ids"])
        if errors:
            return {"success": False, "error": "Validation failed", "errors": errors}
        data["http_exchange_ids"] = ids
    agent_id, agent_name = _caller_identity(ctx)
    if name not in {"create_vulnerability_report", "create_dependency_report"}:
        return await asyncio.to_thread(
            metadata.saved_report, name, data, agent_id, agent_name, warning
        )
    dependency = name == "create_dependency_report"
    data.update(agent_id=agent_id, agent_name=agent_name)
    create = _do_create_dependency if dependency else _do_create
    result = await create(**metadata.creation_arguments(data, dependency=dependency))
    return _with_warning(result, warning)


create_vulnerability_report = metadata.report_tool("create_vulnerability_report", _dispatch)
update_vulnerability_report = metadata.report_tool("update_vulnerability_report", _dispatch)
delete_vulnerability_report = metadata.report_tool("delete_vulnerability_report", _dispatch)
create_dependency_report = metadata.report_tool("create_dependency_report", _dispatch)
list_reports = metadata.report_tool("list_reports", _dispatch)
get_report = metadata.report_tool("get_report", _dispatch)
