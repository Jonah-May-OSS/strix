"""Dispatch native utilities before importing the interactive CLI."""

import contextlib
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
        "viewer-launch",
        "viewer-serve",
        "viewer-pages",
        "viewer-data",
        "viewer-relay",
        "viewer-auth",
        "publish-artifact",
        "run-records",
        "private-history",
        "display-policy",
        "local-policy",
        "wallet-bridge",
        "update-download",
        "update-metadata",
        "analytics-submit",
        "cli-identity",
    }:
        sys.stderr.write("This operation requires the authenticated viewer.\n")
        return 2
    return _run_native(argv)


def run_completions(argv: list[str]) -> int:
    # A partially typed command may contain credentials. Keep it out of child argv.
    return _run_native(["shell-completions"], data=json.dumps(argv).encode())


def force_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(ValueError, OSError):
            reconfigure(encoding="utf-8")


def run_view(argv: list[str]) -> int:
    from strix.interface.viewer.session import start  # noqa: PLC0415

    return start(argv)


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
