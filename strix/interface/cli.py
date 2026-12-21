import atexit as atexit  # noqa: PLC0414 - explicit public hook
import logging
import signal as signal  # noqa: PLC0414 - explicit public hook
from typing import Any

from strix.config import load_settings  # noqa: F401 - native settings validation
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.agents import AgentCoordinator
from strix.core.runner import run_strix_scan
from strix.interface.display import (
    ReportOutput,
    _bind_headless,
    _LiveStatus,
    _resolve_sandbox_image,
    finish_refresh,
    log_run_start,
    open_cli_report,
)
from strix.interface.utils import read_workspace_files
from strix.runtime import session_manager  # noqa: F401 - native refresh cleanup


_bind_headless(globals())
logger = logging.getLogger(__name__)


async def run_cli(args: Any) -> None:
    console, scan_config, report_state = open_cli_report(args)
    coordinator = AgentCoordinator()
    status = _LiveStatus(args)

    with (
        ReportOutput(console, report_state),
        status.live(console, coordinator, report_state) as live,
    ):
        updates = status.start_refresh(coordinator, report_state, console, live)
        try:
            log_run_start(args, scan_config)
            await run_strix_scan(
                scan_config=scan_config,
                scan_id=args.run_name,
                image=_resolve_sandbox_image(),
                local_sources=getattr(args, "local_sources", None) or [],
                extra_files=read_workspace_files(getattr(args, "workspace_files", None)),
                interactive=bool(getattr(args, "interactive", False)),
                max_budget_usd=getattr(args, "max_budget_usd", None),
                max_turns=getattr(args, "max_turns", DEFAULT_MAX_TURNS),
                status_sink=status.note_phase,
                coordinator=coordinator,
            )
        finally:
            await finish_refresh(updates, args.run_name)
