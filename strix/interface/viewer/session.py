"""Browser and application hooks for the native standalone viewer."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from strix.interface.viewer import native


def _event(message: dict[str, Any]) -> None:
    from strix.telemetry import posthog  # noqa: PLC0415 - optional telemetry

    event = message.get("event")
    if event == "cta_clicked":
        posthog.viewer_cta_clicked(
            message.get("cta") or "unknown", surface=message.get("surface") or None
        )
    elif event == "feedback_submitted":
        posthog.viewer_feedback_submitted()
    elif event in {"email_submitted", "email_verified", "report_sent", "work_email_required"}:
        posthog.viewer_email_event(event, purpose=message.get("purpose") or None)


def _host(child: subprocess.Popen[bytes], argv: list[str]) -> int:
    assert child.stdin is not None and child.stdout is not None

    def send(value: object) -> None:
        assert child.stdin is not None
        child.stdin.write(json.dumps(value).encode() + b"\n")
        child.stdin.flush()

    enabled = os.getenv("STRIX_TELEMETRY", "").strip().lower() not in {"0", "false", "no", "off"}
    send(
        {
            "args": argv,
            "private_dir": str(Path.home() / ".strix"),
            "telemetry": enabled,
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
    if enabled:
        from strix.telemetry import posthog  # noqa: PLC0415 - optional telemetry

        posthog.viewer_opened(source="cli", live=plan["live"])
    for line in child.stdout:
        message = json.loads(line)
        if message.get("request") == "settings":
            url = ""
            with contextlib.suppress(Exception):
                url = native.relay_url()
            send(url)
        elif enabled:
            _event(message)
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
