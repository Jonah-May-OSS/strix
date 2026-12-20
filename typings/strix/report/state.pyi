import asyncio
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from agents.usage import Usage

from strix.llm.request_log import LlmRequestEvent

from .usage import LLMUsageLedger

class ReportRollbackError(RuntimeError):
    report_id: str
    cause: BaseException

def get_global_report_state() -> ReportState | None: ...
def set_global_report_state(report_state: ReportState | None) -> None: ...

class ReportState:
    run_name: str | None
    run_record: dict[str, Any]
    _llm_usage: LLMUsageLedger
    run_id: str
    start_time: str
    end_time: str | None
    vulnerability_reports: list[dict[str, Any]]
    final_scan_result: str | None
    scan_config: dict[str, Any] | None
    _run_dir: Path | None
    _last_publication: tuple[int, int] | None
    _pending_usage_save: tuple[asyncio.AbstractEventLoop, asyncio.TimerHandle] | None
    caido_url: str | None
    vulnerability_found_callback: Callable[[dict[str, Any]], None] | None
    vulnerability_updated_callback: Callable[[dict[str, Any]], None] | None
    vulnerability_deleted_callback: Callable[[dict[str, Any]], None] | None
    posthog_scan_ended_sent: bool
    scarf_scan_ended_sent: bool
    scan_ended_exit_reason: str | None
    def __init__(self, run_name: str | None = None): ...
    def get_run_dir(self) -> Path: ...
    def hydrate_from_run_dir(self) -> None: ...
    def add_vulnerability_report(
        self,
        title: str,
        severity: str,
        description: str | None = None,
        impact: str | None = None,
        target: str | None = None,
        technical_analysis: str | None = None,
        poc_description: str | None = None,
        poc_script_code: str | None = None,
        remediation_steps: str | None = None,
        evidence: str | None = None,
        assumptions: str | None = None,
        counterevidence: str | None = None,
        confidence: str | None = None,
        confidence_rationale: str | None = None,
        severity_change_conditions: str | None = None,
        fix_effort: str | None = None,
        cvss: float | None = None,
        cvss_breakdown: dict[str, str] | None = None,
        endpoint: str | None = None,
        method: str | None = None,
        cve: str | None = None,
        cwe: str | None = None,
        code_locations: list[dict[str, Any]] | None = None,
        http_exchange_ids: list[str] | None = None,
        fix_verification: str | None = None,
        fix_pr_body: str | None = None,
        finding_class: str | None = None,
        dependency_metadata: dict[str, str] | None = None,
        agent_id: str | None = None,
        agent_name: str | None = None,
    ) -> str: ...
    def update_vulnerability_report(
        self,
        report_id: str,
        fields: dict[str, Any],
        *,
        update_reason: str | None = None,
        updated_by_agent_id: str | None = None,
        updated_by_agent_name: str | None = None,
    ) -> dict[str, Any] | None: ...
    def delete_vulnerability_report(
        self,
        report_id: str,
        *,
        delete_reason: str,
        deleted_by_agent_id: str | None = None,
        deleted_by_agent_name: str | None = None,
    ) -> dict[str, Any] | None: ...
    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]: ...
    def record_sdk_usage(
        self,
        *,
        agent_id: str,
        usage: Usage | None,
        agent_name: str | None = None,
        model: str | None = None,
    ) -> None: ...
    def record_observed_llm_cost(self, cost: float) -> None: ...
    def get_process_accounting(self) -> dict[str, Any]: ...
    def get_process_llm_providers(self) -> dict[str, dict[str, float]]: ...
    def get_total_llm_usage(self) -> dict[str, Any]: ...
    def get_process_llm_usage(self) -> dict[str, int | float]: ...
    def get_total_llm_cost(self) -> float: ...
    def update_scan_final_fields(
        self,
        executive_summary: str,
        methodology: str,
        technical_analysis: str,
        recommendations: str,
    ) -> None: ...
    def record_mcp_connections(self, names: list[str]) -> None: ...
    def record_mcp_connection_status(self, status: list[dict[str, Any]]) -> None: ...
    def set_scan_config(self, config: dict[str, Any]) -> None: ...
    def save_run_data(self, mark_complete: bool = False, status: str | None = None) -> None: ...
    def cleanup(self, status: str = "stopped") -> None: ...

def record_llm_request(event: LlmRequestEvent) -> None: ...
def begin_timing(starts: dict[str, tuple[datetime, float]], context: object) -> None: ...
def finish_timing(
    starts: dict[str, tuple[datetime, float]], context: object, tool: object
) -> None: ...
def mcp_roster_payload(registry: object) -> list[dict[str, Any]]: ...
def record_mcp_connections(connection_names: list[str]) -> None: ...
def persist_mcp_status(roster: list[dict[str, Any]]) -> None: ...
def note_exit_reason(reason: str) -> None: ...
def record_response_usage(
    state: object,
    ctx: dict[str, Any],
    agent: object,
    response: object,
    fallback: str,
    model_key: str,
) -> None: ...
def usage_identity(
    ctx: dict[str, Any], agent: object, fallback: str, model_key: str
) -> dict[str, Any]: ...
def record_tool_call(
    *, started_at: datetime, agent_id: str | None, tool: str, duration_ms: int
) -> None: ...
def record_openrouter_provider(provider: Any, usage: Any, response_id: Any = None) -> None: ...
def litellm_cost_callback(
    kwargs: Any, completion_response: Any, _start_time: Any = None, _end_time: Any = None
) -> None: ...
def filed_reports_by(agent_id: str) -> list[dict[str, Any]]: ...
def render_filed_report(report: dict[str, Any]) -> str: ...
def render_completion_report(
    *,
    agent_name: str,
    agent_id: str,
    task: str,
    success: bool,
    result_summary: str,
    findings: list[str],
    recommendations: list[str],
    open_items: list[str],
    filed_reports: list[dict[str, Any]] | None = None,
) -> str: ...
