import atexit
import contextlib
import logging
import signal
import sys
import threading
import time
from functools import partial
from typing import Any

from rich.console import Console
from rich.live import Live
from rich.panel import Panel

from strix.config import load_settings
from strix.config.settings import DEFAULT_MAX_TURNS
from strix.core.agents import AgentCoordinator
from strix.core.runner import run_strix_scan
from strix.interface.display import display_finding, display_startup, live_status, summary_panel
from strix.report.state import ReportState, set_global_report_state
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


async def run_cli(args: Any) -> None:  # noqa: PLR0915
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

    report_state = ReportState(args.run_name)
    report_state.hydrate_from_run_dir()
    report_state.set_scan_config(scan_config)
    report_state.save_run_data()

    report_state.vulnerability_found_callback = partial(display_finding, console)
    report_state.vulnerability_updated_callback = partial(display_finding, console, updated=True)
    report_state.vulnerability_deleted_callback = partial(display_finding, console, withdrawn=True)

    def cleanup_on_exit() -> None:
        report_state.cleanup()

    def signal_handler(_signum: int, _frame: Any) -> None:
        report_state.cleanup(status="interrupted")
        sys.exit(1)

    atexit.register(cleanup_on_exit)
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, signal_handler)

    set_global_report_state(report_state)

    startup_phase: list[str] = ["Starting up"]
    coordinator = AgentCoordinator()
    max_budget = getattr(args, "max_budget_usd", None)
    resume_command = (
        ("strix -n" if getattr(args, "non_interactive", False) else "strix")
        + f" --resume {args.run_name}"
        + (f" --max-budget {max_budget!r}" if max_budget else "")
    )
    pause_notice = (
        "Findings and agent progress are saved. Restore the quota, then stop this run "
        f"(Ctrl+C) and continue it with: {resume_command} (plus any MCP or skills options "
        "this run started with). The sandbox is recreated, so files that only exist "
        "inside it are not kept."
    )

    def create_live_status() -> Panel:
        return live_status(coordinator, report_state, startup_phase[0], pause_notice)

    def _note_startup_phase(phase: str) -> None:
        startup_phase[:] = [phase]

    try:
        console.print()

        with Live(
            create_live_status(), console=console, refresh_per_second=2, transient=False
        ) as live:
            stop_updates = threading.Event()

            def update_status() -> None:
                announced = False
                while not stop_updates.is_set():
                    try:
                        paused = coordinator.pause_reason is not None
                        if paused and not announced and not console.is_terminal:
                            # Redirected output shows the panel only at exit.
                            print(  # noqa: T201
                                "Paused: the LLM provider account is out of quota or credits. "
                                f"{pause_notice}",
                                file=sys.stderr,
                                flush=True,
                            )
                        announced = paused
                        live.update(create_live_status())
                        time.sleep(2)
                    except Exception:
                        break

            update_thread = threading.Thread(target=update_status, daemon=True)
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
                    status_sink=_note_startup_phase,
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

    if report_state.final_scan_result:
        console.print()

        console.print(summary_panel(report_state.final_scan_result))
        console.print()
