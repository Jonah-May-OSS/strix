"""Dispatch native utilities before importing the interactive CLI."""

import json
import subprocess
import sys


def _run_native(argv: list[str], *, data: bytes | None = None) -> int:
    from strix.interface.viewer.native import executable  # noqa: PLC0415

    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        sys.stderr.write("Install strix-report or set STRIX_REPORT_BIN to its absolute path.\n")
        return 1
    try:
        return subprocess.run([str(binary), *argv], input=data, check=False).returncode  # noqa: S603
    except OSError:
        sys.stderr.write("Unable to launch strix-report. Check the installed binary.\n")
        return 1
    except KeyboardInterrupt:
        return 130


def run_report(argv: list[str]) -> int:
    if argv and argv[0] in {
        "shell-completions",
        "history-picker",
        "tui-history",
        "terminal-projection",
        "deliver",
        "viewer-pages",
        "viewer-data",
        "viewer-relay",
        "viewer-auth",
        "publish-artifact",
        "run-records",
        "private-history",
        "cli-identity",
    }:
        sys.stderr.write("This operation requires the authenticated viewer.\n")
        return 2
    return _run_native(argv)


def run_completions(argv: list[str]) -> int:
    # A partially typed command may contain credentials. Keep it out of child argv.
    return _run_native(["shell-completions"], data=json.dumps(argv).encode())


def main() -> None:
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
