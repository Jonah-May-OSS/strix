"""Launch and supervise the Bubble Tea TUI."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from strix.config import load_settings, persist_current
from strix.core.hooks import BudgetExceededError
from strix.core.runner import run_strix_scan
from strix.interface import display, interactive
from strix.interface.scan_setup import build_targets_info, prepare_run, telemetry_start
from strix.interface.tui.backend import _RuntimeDisplay
from strix.interface.tui.sidecar import binary_command
from strix.interface.utils import read_workspace_files
from strix.telemetry import report_error


if TYPE_CHECKING:
    import argparse


display._bind_terminal(globals())
GoTuiPreActivationError = interactive.GoTuiPreActivationError
_GO_RUN_HANDSHAKE_TIMEOUT = interactive._GO_RUN_HANDSHAKE_TIMEOUT
logger = logging.getLogger(__name__)


class GoTuiRuntime(_RuntimeDisplay):
    def __init__(self, args: argparse.Namespace) -> None:
        self._init_runtime(args)

    def _start_preparation(self) -> asyncio.Task[None] | None:
        """Kick off the work that runs behind the freshly painted TUI."""
        if self.controller.setup_mode:
            self._setup_preflight = asyncio.create_task(self.check_setup_model())
            return self._setup_preflight
        self.start_scan()
        return None

    async def start_from_setup(self) -> None:
        candidate, targets_changed = self._setup_candidate()
        persist_current()
        # A confirmed target-less launch mounts the working directory for the
        # agent to work in, without making it a scan target.
        candidate.workspace_mount = self.controller.workspace_mount
        if targets_changed:
            # Rebuild the full typed set so path canonicalization and local
            # deduplication match the CLI.
            candidate.target = list(self.controller.targets)
            candidate.target_list = []
            build_targets_info(candidate)
        try:
            prepare_run(candidate)
        except Exception as exc:
            report_error("scan_preparation_failed", exc)
            raise
        telemetry_start(candidate)

        vars(self.args).update(vars(candidate))
        self.init_run_state()
        self.start_scan()

    def start_scan(self) -> None:
        if self.scan_task is None:
            self.scan_task = asyncio.create_task(self._run_scan())

    async def _run_scan(self) -> None:
        image = str(load_settings().runtime.image or "strix-sandbox:latest")
        try:
            await run_strix_scan(
                scan_config=self.scan_config,
                scan_id=self.scan_config["run_name"],
                image=image,
                local_sources=self.args.local_sources or [],
                extra_files=read_workspace_files(getattr(self.args, "workspace_files", None)),
                coordinator=self.coordinator,
                interactive=True,
                max_turns=self.args.max_turns,
                max_budget_usd=self.args.max_budget_usd,
                event_sink=self.capture_event,
                mcp_status_sink=self.capture_mcp_status,
                approval_event_sink=self.capture_approval,
            )
            await self._sync_agent_state()
            self._display_finished()
        except (asyncio.CancelledError, BudgetExceededError):
            self._display_interrupted()
        except Exception as exc:  # noqa: BLE001 - surface after terminal teardown
            self._display_failure(exc)
        finally:
            await self._sync_and_notify()

    binary_command = staticmethod(binary_command)


async def run_go_tui(args: argparse.Namespace) -> None:
    await GoTuiRuntime(args).run()
