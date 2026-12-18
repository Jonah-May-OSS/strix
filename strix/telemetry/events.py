"""Collect process-local properties for the native analytics encoder."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING, Any, Literal

from strix.interface.viewer.native import executable, run_native
from strix.telemetry._common import (
    SESSION_ID,
    base_props,
    exception_props,
    get_scan_phase,
    is_first_run,
)


if TYPE_CHECKING:
    from strix.report.state import ReportState


def _enabled() -> bool:
    # Respect a late opt-out even when settings have already been cached.
    if os.getenv("STRIX_TELEMETRY", "1").strip().lower() not in {
        "1",
        "true",
        "on",
        "yes",
        "y",
        "t",
    }:
        return False
    from strix.config import load_settings  # noqa: PLC0415 - avoid loading settings on opt-out

    return load_settings().telemetry.enabled


def analytics_context() -> dict[str, Any] | None:
    """Pass only approved process metadata to a native worker."""
    try:
        mode = os.getenv("STRIX_REQUIRE_PQC", "0")
        if mode not in {"0", "1"} or not _enabled():
            return None
        # An isolated worker cannot honor custom proxies or CA bundles.
        if any(
            os.getenv(key) or os.getenv(key.lower())
            for key in ("HTTPS_PROXY", "ALL_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
        ):
            return None
        return {
            "enabled": True,
            "session": SESSION_ID,
            "strict": mode == "1",
            "properties": base_props(),
        }
    except Exception:  # noqa: BLE001 - fail closed on unavailable settings
        return None


class Analytics:
    def __init__(self, destination: Literal["posthog", "scarf"]) -> None:
        self.destination = destination

    def _send(self, event: str, properties: dict[str, Any]) -> bool:
        try:
            context = analytics_context()
            if context is None:
                return False
            binary = executable("strix-report", "STRIX_REPORT_BIN")
            if binary is None:
                return False
            if event == "scan_started":
                properties["first_run"] = is_first_run()
            payload = json.dumps(
                {
                    "destination": self.destination,
                    **context,
                    "event": event,
                    "properties": {**context["properties"], **properties},
                },
                allow_nan=False,
            ).encode()
            return (
                run_native([str(binary), "analytics-submit"], payload, timeout=6).strip() == b"true"
            )
        except Exception:  # noqa: BLE001 - optional telemetry cannot interrupt the caller
            return False

    def start(
        self,
        model: str | None,
        scan_mode: str | None,
        is_whitebox: bool,
        interactive: bool,
        has_instructions: bool,
        auth_mode: str | None = None,
    ) -> None:
        self._send(
            "scan_started",
            {
                "model": model,
                "auth_mode": auth_mode or "api_key",
                "scan_mode": scan_mode or "unknown",
                "is_whitebox": is_whitebox,
                "interactive": interactive,
                "has_instructions": has_instructions,
            },
        )

    def finding(self, severity: str, cwe: str | None = None, is_cve: bool = False) -> None:
        self._send("finding_reported", {"severity": severity, "cwe": cwe, "is_cve": is_cve})

    def end(self, report_state: ReportState, exit_reason: str = "completed") -> None:
        flag = f"{self.destination}_scan_ended_sent"
        if getattr(report_state, flag):
            return
        if report_state.scan_ended_exit_reason is None:
            report_state.scan_ended_exit_reason = exit_reason
        try:
            if not _enabled():
                return
            from strix.skills import get_loaded_skill_names  # noqa: PLC0415 - scan shutdown only

            accounting = report_state.get_process_accounting()
            sent = self._send(
                "scan_ended",
                {
                    "auth_mode": report_state.run_record.get("auth_mode") or "api_key",
                    "exit_reason": report_state.scan_ended_exit_reason,
                    "duration_seconds": report_state.get_process_duration_seconds(),
                    "severities": [
                        row.get("severity", "info") for row in report_state.vulnerability_reports
                    ],
                    "usage": accounting["usage"],
                    "providers": accounting["providers"],
                    "skills": get_loaded_skill_names(),
                },
            )
        except Exception:  # noqa: BLE001 - accounting may already be closed during shutdown
            return
        setattr(report_state, flag, sent)

    def error(self, error_type: str, exc: BaseException | None = None) -> None:
        self._send(
            "error",
            {
                "error_type": error_type,
                "phase": get_scan_phase(),
                **(exception_props(exc) if exc is not None else {}),
            },
        )


class ViewerAnalytics(Analytics):
    def viewer_opened(self, source: str, live: bool) -> None:
        self._send("viewer_opened", {"source": source, "live": live})

    def viewer_cta_clicked(self, cta: str, surface: str | None = None) -> None:
        self._send("viewer_cta_clicked", {"cta": cta, "surface": surface})

    def viewer_email_event(self, step: str, purpose: str | None = None) -> None:
        if step in {"email_submitted", "email_verified", "report_sent", "work_email_required"}:
            self._send(f"viewer_{step}", {"purpose": purpose})

    def viewer_feedback_submitted(self) -> None:
        self._send("viewer_feedback_submitted", {})

    def viewer_agent_steered(self) -> None:
        self._send("viewer_agent_steered", {})


posthog = ViewerAnalytics("posthog")
scarf = Analytics("scarf")
