"""Dispatch native utilities before importing the interactive CLI."""

from strix.interface import (
    _dispatch_cli,
    force_utf8_streams,
    run_completions,
    run_offline,
    run_report,
    run_view,
)


main = _dispatch_cli

__all__ = ["force_utf8_streams", "main", "run_completions", "run_offline", "run_report", "run_view"]

if __name__ == "__main__":
    main()
