#!/usr/bin/env python3
"""
Strix Agent Interface
"""

import argparse
import asyncio
import logging
import sys

from strix.config import persist_current
from strix.interface import display
from strix.interface.display import _print_error_panel
from strix.interface.environment import (
    check_docker_installed,
    pull_docker_image,
    validate_environment,
)
from strix.interface.interactive import run_tui
from strix.interface.scan_setup import prepare_run, telemetry_start
from strix.llm.warmup import wait_for_import_warmup
from strix.telemetry import report_error


display._bind_console(globals())
logger = logging.getLogger(__name__)


def _bootstrap_scan(args: argparse.Namespace) -> None:
    """Warm up the model and prepare the run before the interface starts.

    Start-screen launches skip this: they verify the model and prepare the
    run once the user has entered a target.
    """
    display.check_model_startup(sys.modules[__name__])
    persist_current()
    try:
        prepare_run(args)
    except ValueError as e:
        report_error("scan_preparation_failed", e)
        _print_error_panel("SCAN PREPARATION FAILED", str(e))
        sys.exit(1)
    telemetry_start(args)


def main() -> None:
    args = display.console_arguments(sys.modules[__name__])

    check_docker_installed()
    pull_docker_image()
    validate_environment()

    # Everything below imports the scan engine; do not race the warm-up thread.
    wait_for_import_warmup()

    if args.non_interactive or not args.needs_setup:
        _bootstrap_scan(args)

    with display.ReportLifetime(sys.modules[__name__], args.non_interactive):
        if args.non_interactive:
            from strix.interface.cli import run_cli

            asyncio.run(run_cli(args))
        else:
            asyncio.run(run_tui(args))

    display.show_results(args)


if __name__ == "__main__":
    main()
