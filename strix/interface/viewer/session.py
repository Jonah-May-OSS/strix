"""Browser and application hooks for the native standalone viewer."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

from strix.interface.viewer import native


def _host(child: subprocess.Popen[bytes], argv: list[str]) -> int:
    assert child.stdin is not None and child.stdout is not None

    def send(value: object) -> None:
        assert child.stdin is not None
        child.stdin.write(json.dumps(value).encode() + b"\n")
        child.stdin.flush()

    enabled = os.getenv("STRIX_TELEMETRY", "").strip().lower() not in {"0", "false", "no", "off"}
    analytics = None
    if enabled:
        from strix.telemetry.events import analytics_context  # noqa: PLC0415 - respect opt-out

        analytics = analytics_context()
    send(
        {
            "args": argv,
            "private_dir": str(Path.home() / ".strix"),
            "analytics": analytics,
            "pqc": os.getenv("STRIX_REQUIRE_PQC", "0"),
            "transcript": os.getenv("STRIX_TRANSCRIPT_BIN") or None,
        }
    )
    plan = json.loads(child.stdout.readline())
    if "exit" in plan:
        code = int(plan["exit"])
        print(plan["message"], file=sys.stderr if code else sys.stdout)
        return code
    sys.stdout.write(
        f"\nServing {plan['banner']} ({plan['state_label']}) at:\n  {plan['url']}\n"
        "Keep this link private. It authorizes access to the viewer.\n"
        "Press Ctrl-C to stop the viewer.\n\n"
    )
    sys.stdout.flush()
    if plan["open_browser"]:
        import webbrowser  # noqa: PLC0415 - optional browser

        with contextlib.suppress(Exception):
            webbrowser.open(plan["url"])
    for line in child.stdout:
        message = json.loads(line)
        if message.get("request") == "settings":
            url = ""
            with contextlib.suppress(Exception):
                url = native.relay_url()
            send(url)
    return child.wait()


def start(argv: list[str]) -> int:
    binary = native.executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        sys.stderr.write("Install strix-report or set STRIX_REPORT_BIN to its absolute path.\n")
        return 1
    try:
        with subprocess.Popen(  # noqa: S603 - trusted absolute path
            [str(binary), "viewer-serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=native._environment(),
        ) as child:
            try:
                return _host(child, argv)
            finally:
                if child.stdin is not None:
                    with contextlib.suppress(OSError):
                        child.stdin.close()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
    except KeyboardInterrupt:
        sys.stdout.write("\nViewer stopped.\n")
        return 0
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        sys.stderr.write("Cannot start viewer. Check run.json and the strix-report installation.\n")
        return 1
