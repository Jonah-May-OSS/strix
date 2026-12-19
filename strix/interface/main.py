#!/usr/bin/env python3
"""
Strix Agent Interface
"""

import argparse
import asyncio
import logging
import sys

from rich.console import Console

from strix.config import load_settings, persist_current
from strix.core.paths import RUNS_DIR_NAME, run_dir_for  # noqa: F401 - native console callbacks
from strix.interface import display
from strix.interface.cli_args import (
    ResumeError,  # noqa: F401 - native console callbacks
    load_resume_state,  # noqa: F401 - native console callbacks
    parse_arguments,
    resume_run_list_message,  # noqa: F401 - native console callbacks
    terminal_attached,  # noqa: F401 - native console callbacks
)
from strix.interface.environment import (
    check_docker_installed,
    pull_docker_image,
    validate_environment,
)
from strix.interface.interactive import (
    InteractiveInterfaceExitedError,
    InteractiveSetupUnavailableError,
    run_tui,
)
from strix.interface.scan_setup import (
    ModelConnectionError,
    preflight_model_connection,
    preflight_request,
    prepare_run,
    telemetry_start,
)
from strix.interface.update_check import (
    is_binary_install,  # noqa: F401 - native console callbacks
    notify_update,  # noqa: F401 - native console callbacks
    prompt_update_if_available,  # noqa: F401 - native console callbacks
    restart_after_update,  # noqa: F401 - native console callbacks
    start_background_check,  # noqa: F401 - native console callbacks
)
from strix.llm.warmup import start_import_warmup, wait_for_import_warmup
from strix.report.writer import findings_fail_build  # noqa: F401 - native console callbacks
from strix.telemetry import (  # noqa: F401 - native report cleanup
    posthog,
    report_error,
    scarf,
    set_scan_phase,
)
from strix.telemetry.logging import setup_console_logging  # noqa: F401 - native console callbacks


_exception_messages = display._exception_messages
_print_cli_error = display._print_cli_error
_print_error_panel = display._print_error_panel
_print_model_connection_error = display._print_model_connection_error
_subscription_error_hint = display._subscription_error_hint
display_completion_message = display.display_completion_message


logger = logging.getLogger(__name__)

_ROOT_SUBCOMMAND_HELP = display._ROOT_SUBCOMMAND_HELP
_fall_back_to_headless = display._fall_back_to_headless
_pick_run_to_resume = display._pick_run_to_resume


async def warm_up_llm() -> None:
    from strix.config.models import (
        configure_sdk_model_defaults,
        is_known_openai_bare_model,
    )

    console = Console()
    logger.info("Warming up LLM connection")

    raw_model = ""
    try:
        settings = load_settings()
        configure_sdk_model_defaults(settings)
        llm = settings.llm
        raw_model = (llm.model or "").strip()
        if (
            raw_model
            and "/" not in raw_model
            and not is_known_openai_bare_model(raw_model)
            and not llm.api_base
        ):
            console.print(display.unknown_model_panel(raw_model))
            sys.exit(1)

        await preflight_model_connection(raw_model, settings=settings)
        logger.info("LLM warm-up succeeded for model %s", (llm.model or "").strip())

        if settings.dedupe.model:
            from strix.report.dedupe import resolve_dedupe_model

            dedupe_model = settings.dedupe.model.strip()
            raw_model = dedupe_model
            deduper = resolve_dedupe_model(settings.dedupe, dedupe_model)
            # A dedicated dedupe model may route to another provider, which must
            # never receive the main endpoint's headers or body fields; it has
            # its own DEDUPE_LLM_EXTRA_HEADERS and DEDUPE_LLM_EXTRA_BODY.
            await preflight_request(
                deduper,
                model_name=dedupe_model,
                extra_headers=settings.dedupe.extra_headers,
                extra_body=settings.dedupe.extra_body,
                timeout=llm.preflight_timeout,
                api_base_setting="DEDUPE_LLM_API_BASE",
            )
            logger.info("LLM warm-up succeeded for dedupe model %s", dedupe_model)

    except ModelConnectionError:
        logger.debug("Model route warm-up failed", exc_info=True)
        raise
    except Exception as exc:
        logger.debug("LLM warm-up failed", exc_info=True)
        raise ModelConnectionError(raw_model, exc) from exc


HEADLESS_HINT = "If Strix runs without a terminal (CI, nohup, pipes), pass -n to run headless."


def _bootstrap_scan(args: argparse.Namespace) -> None:
    """Warm up the model and prepare the run before the interface starts.

    Start-screen launches skip this: they verify the model and prepare the
    run once the user has entered a target.
    """
    set_scan_phase("preflight")
    try:
        asyncio.run(warm_up_llm())
    except ModelConnectionError as exc:
        report_error("model_connection_failed", exc)
        _print_model_connection_error(exc)
        sys.exit(1)
    persist_current()
    try:
        prepare_run(args)
    except ValueError as e:
        report_error("scan_preparation_failed", e)
        _print_error_panel("SCAN PREPARATION FAILED", str(e))
        sys.exit(1)
    telemetry_start(args)


def main() -> None:
    display.initialize_console(sys.modules[__name__])
    start_import_warmup()

    args = parse_arguments()
    _fall_back_to_headless(args)

    display.check_updates(args)

    if args.resume_picker:
        _pick_run_to_resume(args)

    check_docker_installed()
    pull_docker_image()
    validate_environment()

    # Everything below imports the scan engine; do not race the warm-up thread.
    wait_for_import_warmup()

    if args.non_interactive or not args.needs_setup:
        _bootstrap_scan(args)

    exit_reason = "user_exit"
    try:
        if args.non_interactive:
            from strix.interface.cli import run_cli

            asyncio.run(run_cli(args))
            # Headless runs have no user to quit: the agent either finished
            # (already beaconed as finished_by_tool) or stopped on its own.
            exit_reason = "agent_stopped"
        else:
            asyncio.run(run_tui(args))
    except InteractiveSetupUnavailableError as exc:
        exit_reason = "error"
        report_error("interactive_setup_unavailable", exc)
        _print_error_panel("INTERACTIVE SETUP UNAVAILABLE", str(exc))
        sys.exit(1)
    except InteractiveInterfaceExitedError as exc:
        exit_reason = "error"
        report_error("interactive_interface_exited", exc)
        _print_error_panel("INTERACTIVE INTERFACE STOPPED", f"{exc}.\n{HEADLESS_HINT}")
        sys.exit(1)
    except KeyboardInterrupt:
        exit_reason = "interrupted"
    except Exception as exc:
        exit_reason = "error"
        report_error("unhandled_exception", exc)
        raise
    finally:
        display.finish_report(exit_reason)

    display.show_results(args)


if __name__ == "__main__":
    main()
