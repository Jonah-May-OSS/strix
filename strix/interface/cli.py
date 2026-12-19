import atexit  # noqa: F401 - native report callbacks
import contextlib
import logging
import signal  # noqa: F401 - native report callbacks
import threading
from typing import Any

from rich.console import Console
from rich.live import Live

from strix.config import load_settings
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.agents import AgentCoordinator
from strix.core.runner import run_strix_scan
from strix.interface.display import (
    _LiveStatus,
    display_finding,  # noqa: F401 - native report callback
    display_startup,
    open_report,
    print_summary,
    summary_panel,  # noqa: F401 - native report callback
)
from strix.report.state import (  # noqa: F401 - native report callbacks
    ReportState,
    set_global_report_state,
)
from strix.runtime import session_manager

from .utils import read_workspace_files


logger = logging.getLogger(__name__)


def _resolve_sandbox_image() -> str:
    image = load_settings().runtime.image
    if not image:
        raise RuntimeError(
            "strix_image is not configured. Set it in ~/.strix/cli-config.json.",
        )
    return image


async def run_cli(args: Any) -> None:
    console = Console()

    display_startup(console, args)

    scan_mode = getattr(args, "scan_mode", "deep")

    scan_config: dict[str, Any] = {
        "scan_id": args.run_name,
        "targets": args.targets_info,
        "user_instructions": args.instruction or "",
        "run_name": args.run_name,
        "diff_scope": getattr(args, "diff_scope", {"active": False}),
        "scan_mode": scan_mode,
        "non_interactive": bool(getattr(args, "non_interactive", False)),
        "local_sources": getattr(args, "local_sources", None) or [],
        "workspace_files": getattr(args, "workspace_files", None) or [],
        "scope_mode": getattr(args, "scope_mode", "auto"),
        "skills": list(getattr(args, "skills", None) or []),
        "diff_base": getattr(args, "diff_base", None),
        "resume_instruction": getattr(args, "user_explicit_instruction", None) or "",
    }

    report_state = open_report(console, args.run_name, scan_config)

    coordinator = AgentCoordinator()
    status = _LiveStatus(args)

    try:
        console.print()

        with Live(
            status.panel(coordinator, report_state),
            console=console,
            refresh_per_second=2,
            transient=False,
        ) as live:
            stop_updates = threading.Event()

            update_thread = threading.Thread(
                target=status.refresh,
                args=(coordinator, report_state, console, live, stop_updates),
                daemon=True,
            )
            update_thread.start()

            try:
                logger.info(
                    "CLI launching scan: run_name=%s targets=%d interactive=%s",
                    args.run_name,
                    len(scan_config.get("targets") or []),
                    bool(getattr(args, "interactive", False)),
                )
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
                stop_updates.set()
                update_thread.join(timeout=1)
                with contextlib.suppress(Exception):
                    await session_manager.cleanup(args.run_name)

    except Exception as e:
        console.print(f"[bold red]Error during penetration test:[/] {e}")
        raise

    print_summary(console, report_state)
