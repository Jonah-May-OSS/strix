import asyncio
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, cast
from uuid import uuid4

from strix.config import codex
from strix.config.loader import load_settings
from strix.core.paths import run_dir_for, runtime_state_dir
from strix.report.pricing import pricing_models, provider_receipt, sdk_quote
from strix.report.usage import LLMUsageLedger
from strix.report.writer import (
    finding_record,
    finish_withdrawal,
    format_document,
    publish_run,
    repository_context,
    restore_report,
    usage_deadline,
)


if TYPE_CHECKING:
    from agents.usage import Usage

    from strix.llm.request_log import LlmRequestEvent


logger = logging.getLogger(__name__)

_global_report_state: Optional["ReportState"] = None


class ReportRollbackError(RuntimeError):
    """Raised when a failed deletion could not rewrite the on-disk indexes.

    The report is still on file in memory; the indexes are rewritten from
    memory on the next save.
    """

    def __init__(self, report_id: str, *, cause: BaseException) -> None:
        self.report_id = report_id
        self.cause = cause
        super().__init__(
            f"Deletion of report '{report_id}' failed ({cause}) and the on-disk indexes "
            "could not be restored; the report is still on file and the indexes are "
            "rewritten on the next save"
        )


def _strix_version() -> str | None:
    """Best-effort package version for the SARIF tool.driver.version field."""
    try:
        return version("strix-agent")
    except PackageNotFoundError:
        return None


def get_global_report_state() -> Optional["ReportState"]:
    return _global_report_state


def set_global_report_state(report_state: Optional["ReportState"]) -> None:
    global _global_report_state  # noqa: PLW0603
    _global_report_state = report_state
    # New run: drop any streamed-cost entries a prior run left unconsumed.
    streamed_openrouter_costs.clear()


class ReportState:
    """Per-scan product artifact state plus artifact writer.

    The Agents SDK owns model/tool execution, tracing, and conversation
    persistence. This store keeps only Strix-owned scan artifacts and
    report metadata. Live UI projections belong to the interface layer.

    It does not consume SDK tracing processors.
    """

    def __init__(self, run_name: str | None = None):
        self.run_name = run_name
        self.run_id = run_name or f"run-{uuid4().hex[:8]}"
        self.start_time = datetime.now(UTC).isoformat()
        self.end_time: str | None = None

        self.vulnerability_reports: list[dict[str, Any]] = []
        self.final_scan_result: str | None = None

        self.scan_results: dict[str, Any] | None = None
        self.scan_config: dict[str, Any] | None = None
        self._llm_usage = LLMUsageLedger()
        auth_mode = codex.auth_mode(load_settings().llm.model)
        self._llm_usage.zero_cost = auth_mode == "subscription"
        self.run_record: dict[str, Any] = {
            "run_id": self.run_id,
            "run_name": self.run_name,
            "start_time": self.start_time,
            "end_time": None,
            "status": "running",
            "auth_mode": auth_mode,
            "targets_info": [],
            "llm_usage": self._build_llm_usage_record(),
        }
        self._run_dir: Path | None = None
        self._llm_usage_record_stale = False
        self._last_publication: tuple[int, int] | None = None
        self._usage_deadline_ns = 0
        self._pending_usage_save: asyncio.TimerHandle | None = None

        self.caido_url: str | None = None
        self.vulnerability_found_callback: Callable[[dict[str, Any]], None] | None = None
        self.vulnerability_updated_callback: Callable[[dict[str, Any]], None] | None = None
        self.vulnerability_deleted_callback: Callable[[dict[str, Any]], None] | None = None

        self._sarif_repo_ctx: dict[str, Any] | None = None
        self._sarif_repo_ctx_ready: bool = False

        self.posthog_scan_ended_sent: bool = False
        self.scarf_scan_ended_sent: bool = False
        self.scan_ended_exit_reason: str | None = None

    def get_run_dir(self) -> Path:
        if self._run_dir is None:
            run_dir_name = self.run_name if self.run_name else self.run_id
            self._run_dir = run_dir_for(run_dir_name)
            self._run_dir.mkdir(parents=True, exist_ok=True)

        return self._run_dir

    def hydrate_from_run_dir(self) -> None:
        """Reload prior-scan state from ``{run_dir}/`` for resume.

        Restores:

        - ``vulnerability_reports`` from ``vulnerabilities.json`` so
          :meth:`add_vulnerability_report` doesn't allocate a colliding
          ``vuln-0001`` and overwrite the prior on-disk MD.
        - ``run_record`` from ``run.json`` so timestamps, run inputs,
          status, and final report state have one public source of truth.

        Idempotent on missing files (fresh runs land here too via the
        same code path). **Raises on corruption** — silently swallowing
        a corrupt ``vulnerabilities.json`` would let the next vuln
        allocate ``vuln-0001`` and overwrite the prior MD on disk
        (data loss). Caller is expected to fail the run loud and let
        the user inspect ``{run_dir}`` or pick a fresh ``--run-name``.
        """
        run_dir = self.get_run_dir()

        saved, usage = restore_report(run_dir)
        data = saved["record"]
        if data:
            # Validate accounting before committing any of the saved state.
            data["llm_usage"] = self._llm_usage.hydrate_document(usage)
            self._llm_usage_record_stale = False
            self.run_record.update(data)
            start, end = saved["times"]
            if start is not None:
                self.start_time = start
            if end is not None:
                self.end_time = end
            if saved["markdown"] is not None:
                self.scan_results = data["scan_results"]
                self.final_scan_result = saved["markdown"]
            logger.info("report state hydrated run.json from %s", run_dir)

        snapshot = saved["findings"]
        if snapshot is not None:
            self.vulnerability_reports = snapshot
            logger.info(
                "report state hydrated %d vulnerability report(s)", len(self.vulnerability_reports)
            )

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
    ) -> str:
        report = finding_record(
            "create",
            {
                "active_ids": [row.get("id") for row in self.vulnerability_reports],
                "history": self.run_record.get("deleted_vulnerability_reports"),
                "title": title,
                "severity": severity,
                "description": description,
                "impact": impact,
                "target": target,
                "technical_analysis": technical_analysis,
                "poc_description": poc_description,
                "poc_script_code": poc_script_code,
                "remediation_steps": remediation_steps,
                "evidence": evidence,
                "assumptions": assumptions,
                "counterevidence": counterevidence,
                "confidence": confidence,
                "confidence_rationale": confidence_rationale,
                "severity_change_conditions": severity_change_conditions,
                "fix_effort": fix_effort,
                "cvss": cvss,
                "cvss_breakdown": cvss_breakdown,
                "endpoint": endpoint,
                "method": method,
                "cve": cve,
                "cwe": cwe,
                "code_locations": code_locations,
                "http_exchange_ids": http_exchange_ids,
                "fix_verification": fix_verification,
                "fix_pr_body": fix_pr_body,
                "finding_class": finding_class,
                "dependency_metadata": dependency_metadata,
                "agent_id": agent_id,
                "agent_name": agent_name,
            },
        )
        if report is None or not isinstance(report.get("id"), str) or not report["id"]:
            raise OSError("Missing report ID from native writer")

        report_id: str = report["id"]
        if self.vulnerability_found_callback:
            self.vulnerability_found_callback(report)

        self.vulnerability_reports.append(report)
        logger.info(f"Added vulnerability report: {report_id} - {title}")
        from strix.telemetry import posthog, scarf

        posthog.finding(severity, cwe=cwe, is_cve=bool(cve))
        scarf.finding(severity, cwe=cwe, is_cve=bool(cve))

        self.save_run_data()
        return report_id

    def update_vulnerability_report(
        self,
        report_id: str,
        fields: dict[str, Any],
        *,
        update_reason: str | None = None,
        updated_by_agent_id: str | None = None,
        updated_by_agent_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Apply a revision to an existing report, keeping its id.

        A field that only describes a field this update replaces is dropped when
        the update carries no replacement for it, so the revised report cannot
        state a new rating beside the superseded reasoning for the old one.

        Returns the revised report, or ``None`` when the id is unknown or when
        nothing in ``fields`` changes it.
        """
        report = next((r for r in self.vulnerability_reports if r.get("id") == report_id), None)
        if report is None:
            logger.warning("cannot update unknown vulnerability report %s", report_id)
            return None

        revised = finding_record(
            "revise",
            {
                "report": report,
                "fields": fields,
                "reason": update_reason,
                "agent_id": updated_by_agent_id,
                "agent_name": updated_by_agent_name,
            },
        )
        if revised is None:
            return None

        # Persistence must accept the revision before local state changes. A
        # failed callback leaves the old evidence intact and the update retryable.
        if self.vulnerability_updated_callback:
            self.vulnerability_updated_callback(revised)
        report.clear()
        report.update(revised)

        logger.info(
            "Updated vulnerability report %s (%s)",
            report_id,
            ", ".join(revised["update_history"][-1]["fields"]),
        )

        self.save_run_data()
        return report

    def delete_vulnerability_report(
        self,
        report_id: str,
        *,
        delete_reason: str,
        deleted_by_agent_id: str | None = None,
        deleted_by_agent_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Withdraw a report from the run, keeping a record of the withdrawal.

        Returns the removed report, or ``None`` when the id is unknown. Every
        agent in a run shares one trust boundary, so any of them may withdraw
        any report (just as any of them may revise one); the run record keeps
        who filed it, who withdrew it and why. The report leaves
        ``vulnerability_reports`` and its rendered artifacts, and its id is
        never reissued.

        The rewritten artifacts and the ``vulnerability_deleted_callback`` must
        both accept the deletion first: if either fails the report is put back
        and the error propagates, so the deletion can be retried
        (:class:`ReportRollbackError` when the indexes could not be put back).
        """
        report = next((r for r in self.vulnerability_reports if r.get("id") == report_id), None)
        if report is None:
            logger.warning("cannot delete unknown vulnerability report %s", report_id)
            return None

        history_key = "deleted_vulnerability_reports"
        had_history = history_key in self.run_record
        history = self.run_record.get(history_key, [])
        patch = finding_record(
            "deletion",
            {
                "history": history,
                "report": {
                    key: report.get(key)
                    for key in ("id", "title", "severity", "timestamp", "agent_id")
                },
                "reason": delete_reason,
                "agent_id": deleted_by_agent_id,
                "agent_name": deleted_by_agent_name,
            },
        )
        if patch is None:
            raise OSError("Missing deletion record from native writer")

        entry = patch["entry"]
        updated = [history[i] for i in patch["keep"]]
        updated.append(entry)
        deleted_at = entry["deleted_at"]
        position = self.vulnerability_reports.index(report)

        self.vulnerability_reports.remove(report)
        self.run_record[history_key] = updated
        try:
            # Local artifacts first: they can be put back if persistence then
            # refuses, whereas a row deleted elsewhere cannot.
            self._sync_llm_usage_record()
            self._write_artifacts()
            if self.vulnerability_deleted_callback:
                self.vulnerability_deleted_callback({**report, "deletion": entry.copy()})
        except Exception as exc:
            self.vulnerability_reports.insert(position, report)
            if had_history:
                self.run_record[history_key] = history
            else:
                self.run_record.pop(history_key, None)
            try:
                self._write_artifacts()
            except Exception as rollback_exc:
                logger.exception(
                    "could not restore artifacts after failed deletion of %s", report_id
                )
                raise ReportRollbackError(report_id, cause=exc) from rollback_exc
            raise

        try:
            finish_withdrawal(self.get_run_dir(), report_id, deleted_at)
        except OSError:
            logger.exception("could not remove withdrawn report Markdown for %s", report_id)

        logger.info("Deleted vulnerability report %s - %s", report_id, report.get("title"))
        return report

    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
        return list(self.vulnerability_reports)

    def record_sdk_usage(
        self,
        *,
        agent_id: str,
        usage: "Usage | None",
        agent_name: str | None = None,
        model: str | None = None,
    ) -> None:
        """Record SDK-native token usage for one completed model run/cycle."""
        if self._llm_usage.record(
            agent_id=agent_id,
            agent_name=agent_name,
            model=model,
            usage=usage,
        ):
            self._llm_usage_record_stale = True
            self._save_usage_soon()

    def _save_usage_soon(self) -> None:
        """Persist new usage now, or once the save interval has passed.

        With many agents a save per model reply keeps the event loop busy
        writing files instead of reading model streams.
        """
        if self._pending_usage_save is not None:
            return
        # Resolve once, only if usage arrives after a publication. Keep the
        # deadline locally even when a synchronous caller has no event loop.
        if self._last_publication is not None:
            try:
                self._usage_deadline_ns = usage_deadline(*self._last_publication)
            except OSError:
                logger.warning("Usage deadline unavailable, retaining pending usage", exc_info=True)
                return
            self._last_publication = None
        remaining = self._usage_deadline_ns - time.monotonic_ns()
        if remaining <= 0:
            self.save_run_data()
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # No loop to defer on: the next save of any kind carries the usage.
            return
        self._pending_usage_save = loop.call_later(
            remaining / 1_000_000_000, self._save_pending_usage
        )

    def _save_pending_usage(self) -> None:
        self._pending_usage_save = None
        self.save_run_data()

    def record_observed_llm_cost(self, cost: float) -> None:
        self._llm_usage.record_observed_cost(cost)

    def record_llm_provider(
        self,
        provider: str,
        *,
        agent_id: str | None,
        input_tokens: int,
        cached_tokens: int,
        cost: float,
    ) -> None:
        self._llm_usage.record_provider(
            provider,
            agent_id=agent_id,
            input_tokens=input_tokens,
            cached_tokens=cached_tokens,
            cost=cost,
            cache_block_tokens=load_settings().llm.cache_block_tokens,
        )

    def get_process_accounting(self) -> dict[str, Any]:
        """Read elapsed time, usage and provider deltas from one ledger snapshot."""
        return self._llm_usage.process_totals()

    def get_process_llm_providers(self) -> dict[str, dict[str, float]]:
        """Per-provider usage since this process started, like get_process_llm_usage."""
        return dict(self.get_process_accounting()["providers"])

    def get_total_llm_usage(self) -> dict[str, Any]:
        if self._llm_usage_record_stale:
            self._sync_llm_usage_record()
        return dict(self.run_record.get("llm_usage") or self._build_llm_usage_record())

    def get_process_llm_usage(self) -> dict[str, int | float]:
        """Return LLM usage accumulated since this process started."""
        return dict(self.get_process_accounting()["usage"])

    def get_total_llm_cost(self) -> float:
        """Live accumulated LLM cost, independent of the persisted run-record snapshot."""
        return self._llm_usage.total_cost

    def update_scan_final_fields(
        self,
        executive_summary: str,
        methodology: str,
        technical_analysis: str,
        recommendations: str,
    ) -> None:
        document = format_document(
            "report-state",
            {
                "action": "finalize",
                "sections": [executive_summary, methodology, technical_analysis, recommendations],
            },
        )
        self.scan_results = document["results"]
        self.final_scan_result = document["markdown"]
        self.run_record["scan_results"] = self.scan_results

        logger.info("Updated scan final fields")
        self.save_run_data(mark_complete=True)
        from strix.telemetry import posthog, scarf

        posthog.end(self, exit_reason="finished_by_tool")
        scarf.end(self, exit_reason="finished_by_tool")

    def _record_connections(self, action: str, field: str, rows: list[Any]) -> None:
        patch = format_document(
            "report-state",
            {"action": action, "previous": self.run_record.get(field), "rows": rows},
        )
        if patch:
            self.run_record.update(patch)
            self.save_run_data()

    def record_mcp_connections(self, names: list[str]) -> None:
        self._record_connections("connection_names", "mcp_connections", names)

    def record_mcp_connection_status(self, status: list[dict[str, Any]]) -> None:
        # Drop connection configuration before crossing the private pipe.
        fields = ("name", "provider", "tool_count", "dead")
        rows = [{k: row[k] for k in fields if k in row} for row in status]
        self._record_connections("connection_status", "mcp_connection_status", rows)

    def set_scan_config(self, config: dict[str, Any]) -> None:
        plan = format_document("report-state", {"action": "begin"})
        fields = {
            key: config.get(source, default) for key, (source, default) in plan["fields"].items()
        }
        fields["non_interactive"] = bool(fields["non_interactive"])
        fields["skills"] = list(fields["skills"] or [])
        self.scan_config = config
        for key in plan["remove"]:
            self.run_record.pop(key, None)
        self.run_record.update(plan["set"])
        self.run_record.update(fields)
        self.end_time = None
        self.scan_results = None
        self.final_scan_result = None
        self._sarif_repo_ctx_ready = False
        self._sarif_repo_ctx = None

    def save_run_data(self, mark_complete: bool = False, status: str | None = None) -> None:
        if mark_complete or status:
            patch = format_document(
                "report-state",
                {
                    "action": "close",
                    "current": self.run_record.get("status"),
                    "complete": mark_complete,
                    "status": status,
                    "end_time": self.end_time,
                    "now": datetime.now(UTC).isoformat(),
                },
            )
            if patch:
                self.run_record.update(patch)
                self.end_time = patch["end_time"]

        self._sync_llm_usage_record()
        self._save_artifacts()

    def cleanup(self, status: str = "stopped") -> None:
        self.save_run_data(status=status)

    def _coverage_snapshot(self) -> dict[str, Any] | None:
        """Assemble the coverage record, or None when it can't be built.

        Coverage is a secondary artifact: a failure here must not cost the
        caller its findings, so this swallows and logs rather than raising
        into :meth:`_save_artifacts`.
        """
        try:
            from strix.report.coverage import coverage_snapshot, read_agent_graph
            from strix.tools.coverage.tools import get_coverage_entries

            return coverage_snapshot(
                entries=get_coverage_entries(),
                agent_graph=read_agent_graph(runtime_state_dir(self.get_run_dir())),
                vulnerability_reports=self.vulnerability_reports,
                exit_reason=self.scan_ended_exit_reason,
            )
        except Exception:
            logger.exception("coverage document build failed (non-fatal)")
            return None

    def _save_artifacts(self) -> None:
        """Write scan artifacts under ``run_dir``; a write failure is logged."""
        try:
            self._write_artifacts()
        except (OSError, RuntimeError):
            logger.exception("Failed to save scan data")

    def _write_artifacts(self) -> None:
        """Write scan artifacts under ``run_dir``, raising when the index or
        run record cannot be written."""
        if self._pending_usage_save is not None:
            self._pending_usage_save.cancel()
            self._pending_usage_save = None
        started = time.monotonic_ns()
        try:
            self._write_artifacts_now()
        finally:
            self._last_publication = (started, time.monotonic_ns())

    def _write_artifacts_now(self) -> None:
        run_dir = self.get_run_dir()
        try:
            context = self._sarif_repository_context()
        except (OSError, ValueError):
            logger.exception("SARIF repository context unavailable")
            context = None
        warnings = publish_run(
            run_dir,
            self.run_record,
            self.vulnerability_reports,
            coverage=self._coverage_snapshot(),
            executive=self.final_scan_result,
            tool_version=_strix_version(),
            context=context,
        )
        for artifact in warnings:
            logger.warning("%s publication failed (non-fatal)", artifact)
        logger.info("Essential scan data saved to: %s", run_dir)

    def _sarif_repository_context(self) -> dict[str, Any] | None:
        if not self._sarif_repo_ctx_ready:
            self._sarif_repo_ctx = repository_context(self.run_record.get("targets_info"))
            self._sarif_repo_ctx_ready = True
        return self._sarif_repo_ctx

    def _sync_llm_usage_record(self) -> None:
        self.run_record["llm_usage"] = self._build_llm_usage_record()
        self._llm_usage_record_stale = False

    def _build_llm_usage_record(self) -> dict[str, Any]:
        return self._llm_usage.to_record()


def _response_id(completion_response: Any) -> str | None:
    response_id = getattr(completion_response, "id", None)
    if response_id is None and isinstance(completion_response, dict):
        response_id = cast("dict[str, Any]", completion_response).get("id")
    return response_id if isinstance(response_id, str) and response_id else None


class StreamedOpenRouterCosts:
    """Correlates OpenRouter's per-stream cost from the parser to the cost callback.

    LiteLLM rebuilds streamed responses from token-only chunks and drops the
    ``usage.cost`` OpenRouter reports in its final stream chunk (its non-streamed
    path preserves it; streaming snapshots hidden params at stream start). Every
    scan streams, so the OpenRouter streaming handler (see strix.config.models)
    records the cost here keyed by response id, and the callback takes it back out
    for the matching rebuilt response. Entries are removed on read; ``clear()``
    runs per scan so nothing accumulates across runs.
    """

    def __init__(self) -> None:
        self._costs: dict[str, float] = {}
        self._lock = threading.Lock()

    def remember(self, response_id: Any, usage: Any) -> None:
        if not isinstance(usage, dict) or not isinstance(response_id, str) or not response_id:
            return
        cost, _, _ = provider_receipt(usage)
        if cost is None:
            return
        with self._lock:
            self._costs[response_id] = cost

    def take(self, completion_response: Any) -> float | None:
        response_id = _response_id(completion_response)
        if response_id is None:
            return None
        with self._lock:
            return self._costs.pop(response_id, None)

    def clear(self) -> None:
        with self._lock:
            self._costs.clear()


streamed_openrouter_costs = StreamedOpenRouterCosts()


def record_llm_request(event: "LlmRequestEvent") -> None:
    """Request-log sink: each provider attempt's timing, kept in run.json's ``llm_requests``."""
    report_state = get_global_report_state()
    if report_state is None:
        return
    details = event.details or {}
    report_state.run_record.setdefault("llm_requests", []).append(
        {
            "started_at": event.started_at.isoformat(),
            "agent_id": event.agent_id,
            "model": event.model,
            "provider": details.get("upstream_provider") or event.provider,
            "outcome": event.outcome,
            "status": event.status_code,
            "duration_ms": event.duration_ms,
            "ttft_ms": event.time_to_first_token_ms,
            "input_tokens": event.input_tokens,
            "cached_tokens": event.cached_input_tokens,
            "output_tokens": event.output_tokens,
            "retry_attempt": event.retry_attempt,
        }
    )


def record_tool_call(
    *, started_at: datetime, agent_id: str | None, tool: str, duration_ms: int
) -> None:
    """Each tool call's timing, kept in run.json's ``tool_calls``."""
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.run_record.setdefault("tool_calls", []).append(
        {
            "started_at": started_at.isoformat(),
            "agent_id": agent_id,
            "tool": tool,
            "duration_ms": duration_ms,
        }
    )


def record_openrouter_provider(provider: Any, usage: Any) -> None:
    """Tally which upstream provider served a stream, from its final usage chunk.

    OpenRouter spreads one model across many providers whose prices, quantization
    and prompt caching differ, so this is what shows where a scan's tokens went.
    """
    # Deferred: request_log pulls in the agents SDK, which strix.report must not import.
    from strix.llm.request_log import current_call_context

    report_state = get_global_report_state()
    if report_state is None or not isinstance(usage, dict):
        return
    cost, tokens, cached = provider_receipt(usage)
    report_state.record_llm_provider(
        provider if isinstance(provider, str) and provider else "unknown",
        agent_id=current_call_context().agent_id,
        input_tokens=tokens,
        cached_tokens=cached,
        cost=cost or 0.0,
    )


def litellm_cost_callback(
    kwargs: Any,
    completion_response: Any,
    _start_time: Any = None,
    _end_time: Any = None,
) -> None:
    """LiteLLM ``success_callback`` adapter; forwards observed cost to the active scan."""
    usage = (
        completion_response.get("usage")
        if isinstance(completion_response, dict)
        else getattr(completion_response, "usage", None)
    )
    cost, _, _ = provider_receipt(
        usage, kwargs, getattr(completion_response, "_hidden_params", None)
    )

    # Recover the exact OpenRouter cost the streaming handler stashed for this
    # response — LiteLLM drops it from streamed usage, so nothing above sees it.
    if cost is None:
        cost = streamed_openrouter_costs.take(completion_response)

    if cost is None:
        cost = _estimate_response_cost(kwargs, completion_response)

    if cost is None or cost <= 0:
        return
    report_state = get_global_report_state()
    if report_state is None:
        return
    try:
        report_state.record_observed_llm_cost(cost)
    except Exception:
        logger.exception("Failed to record observed LiteLLM cost")


def _estimate_response_cost(kwargs: Any, completion_response: Any) -> float | None:
    """Best-effort LiteLLM cost-map estimate when no provider-reported cost exists.

    LiteLLM strips provider cost fields when rebuilding streamed responses and
    returns no ``response_cost`` for models missing from its cost map, so try
    the provider-prefixed name, the raw name, and the bare model name.
    """
    model = kwargs.get("model") if isinstance(kwargs, dict) else None
    if not isinstance(model, str) or not model:
        if isinstance(completion_response, dict):
            model = cast("dict[str, Any]", completion_response).get("model")
        else:
            model = getattr(completion_response, "model", None)
    if not isinstance(model, str) or not model:
        return None

    provider = None
    litellm_params = kwargs.get("litellm_params") if isinstance(kwargs, dict) else None
    if isinstance(litellm_params, dict):
        provider = litellm_params.get("custom_llm_provider")

    usage_payload = _usage_payload(completion_response)
    if usage_payload is None:
        return None

    return sdk_quote(
        usage_payload, pricing_models(model, provider if isinstance(provider, str) else None)
    )


def _usage_payload(completion_response: Any) -> dict[str, Any] | None:
    """Token counts as a plain dict, detached from the response's provider metadata."""
    usage: Any = getattr(completion_response, "usage", None)
    if usage is None and isinstance(completion_response, dict):
        usage = cast("dict[str, Any]", completion_response).get("usage")
    if usage is None:
        return None
    if hasattr(usage, "model_dump"):
        usage = usage.model_dump()
    if not isinstance(usage, dict):
        return None
    payload = cast("dict[str, Any]", usage)
    if not payload.get("total_tokens") and not (
        payload.get("prompt_tokens") or payload.get("completion_tokens")
    ):
        return None
    return payload
