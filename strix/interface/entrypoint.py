"""Dispatch native utilities before importing the interactive CLI."""

import sys

from strix.interface import force_utf8_streams, run_completions, run_offline, run_report, run_view


__all__ = ["force_utf8_streams", "main", "run_completions", "run_report", "run_view"]


def main() -> None:
    if (code := run_offline(sys.argv)) is not None:
        sys.exit(code)

    from strix.interface.main import main as run_cli  # noqa: PLC0415

    run_cli()


if __name__ == "__main__":
    main()
