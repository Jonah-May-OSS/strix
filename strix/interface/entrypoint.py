"""Dispatch native utilities before importing the interactive CLI."""

import sys

from strix.interface import force_utf8_streams, run_completions, run_report, run_view


__all__ = ["force_utf8_streams", "main", "run_completions", "run_report", "run_view"]


def main() -> None:
    if sys.argv[1:2] == ["view"]:
        if sys.platform == "win32":
            force_utf8_streams()
        sys.exit(run_view(sys.argv[2:]))
    if sys.argv[1:2] in (["completion"], ["completions"]):
        sys.exit(run_completions(sys.argv[2:]))
    if sys.argv[1:2] == ["report"]:
        sys.exit(run_report(sys.argv[2:]))
    if sys.argv[1:2] == ["ticket"]:
        sys.exit(run_report(sys.argv[1:]))

    from strix.interface.main import main as run_cli  # noqa: PLC0415

    run_cli()


if __name__ == "__main__":
    main()
