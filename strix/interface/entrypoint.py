"""Dispatch saved reporting before importing the interactive CLI."""

import subprocess
import sys


def run_report(argv: list[str]) -> int:
    from strix.interface.viewer.native import executable  # noqa: PLC0415

    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        sys.stderr.write("Install strix-report or set STRIX_REPORT_BIN to its absolute path.\n")
        return 1
    if argv and argv[0] in {
        "deliver",
        "viewer-pages",
        "viewer-data",
        "viewer-relay",
        "publish-artifact",
    }:
        sys.stderr.write("This operation requires the authenticated viewer.\n")
        return 2
    try:
        return subprocess.run([str(binary), *argv], check=False).returncode  # noqa: S603
    except OSError:
        sys.stderr.write("Unable to launch strix-report. Check the installed binary.\n")
        return 1
    except KeyboardInterrupt:
        return 130


def main() -> None:
    if sys.argv[1:2] == ["report"]:
        sys.exit(run_report(sys.argv[2:]))
    if sys.argv[1:2] == ["ticket"]:
        sys.exit(run_report(sys.argv[1:]))

    from strix.interface.main import main as run_cli  # noqa: PLC0415

    run_cli()


if __name__ == "__main__":
    main()
