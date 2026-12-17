"""Protocol boundaries between the application, Rust picker and terminal."""

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from strix.interface import resume_picker
from strix.interface.resume_picker import (
    PickerUnavailableError,
    RunSummary,
    list_run_summaries,
    pick_run,
)


if sys.platform == "linux":
    import pty
    import select
    import signal
    import termios
    import time


def test_picker_requires_interactive_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", Mock(isatty=lambda: False))
    with pytest.raises(PickerUnavailableError, match="interactive terminal"):
        pick_run([], runs_dir="strix_runs")


@pytest.mark.parametrize("reply", [b"-1", b"2", b"true", b"1", b"bad"])
def test_reject_invalid_indices_and_missing_state(
    reply: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = [
        RunSummary("valid", "", "", "", "completed", 0, resumable=True),
        RunSummary("missing", "", "", "", "failed", 0, resumable=False),
    ]
    monkeypatch.setattr(sys, "stdin", Mock(isatty=lambda: True))
    monkeypatch.setattr(sys, "stdout", Mock(isatty=lambda: True))
    monkeypatch.setattr(resume_picker, "executable", lambda *_: "test")
    monkeypatch.setattr(subprocess, "run", Mock(return_value=Mock(stderr=reply)))
    with pytest.raises(PickerUnavailableError):
        pick_run(runs, runs_dir="strix_runs")


@pytest.mark.skipif(
    sys.platform != "linux" or not os.getenv("STRIX_REPORT_BIN"), reason="Linux PTY and Rust binary"
)
@pytest.mark.parametrize("keys", ["é", "arrow", "page", "cancel", "signal"])
def test_native_picker_in_terminal(keys: str) -> None:
    # Run the adapter in a fresh session with a controlling terminal. The child
    # still receives summaries on stdin, just as in the packaged application.
    pid, master = pty.fork()
    if pid == 0:
        try:
            sys.stdin = sys.__stdin__
            sys.stdout = sys.__stdout__
            termios.tcsetwinsize(1, (12, 110))
            rows = [
                RunSummary(
                    f"row-{i}", "café" if i == 2 else "demo", "", "", "completed", i, resumable=True
                )
                for i in range(8)
            ]
            initial = termios.tcgetattr(0)
            selected = pick_run(rows, runs_dir="example")
            os.write(1, f"result {selected.run_name if selected else 'none'}\n".encode())
            os._exit(0 if termios.tcgetattr(0) == initial else 2)
        except BaseException:  # noqa: BLE001 - never unwind into pytest after fork
            os._exit(1)

    output = bytearray()
    sent = False
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    output.extend(os.read(master, 8192))
                except OSError:
                    break
                if not sent and b"esc cancel" in output:
                    if keys == "signal":
                        child = Path(f"/proc/{pid}/task/{pid}/children").read_text().strip()
                        os.kill(int(child), signal.SIGINT)
                    else:
                        data = {
                            "é": "é\r".encode(),
                            "arrow": b"\x1b[B\r",
                            "page": b"\x1b[6~\r",
                            "cancel": b"\x03",
                        }
                        os.write(master, data[keys])
                    sent = True
        done, status = os.waitpid(pid, 0 if time.monotonic() < deadline else os.WNOHANG)
        if not done:
            os.killpg(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            pytest.fail("picker did not exit")
    finally:
        os.close(master)
    assert status == 0, output
    assert b"\x1b[?25l" in output and b"\x1b[?25h" in output
    expected = {"é": "row-2", "arrow": "row-1", "page": "row-4"}.get(keys, "none")
    assert f"result {expected}".encode() in output


def test_native_summary_adapter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert list_run_summaries() == []
    root = tmp_path / "strix_runs" / "example"
    (root / ".state").mkdir(parents=True)
    (root / "run.json").write_text('{"status":"completed"}')
    (root / ".state" / "agents.json").touch()
    assert list_run_summaries(cwd=tmp_path) == [
        RunSummary("example", "", "", "", "completed", 0, resumable=True)
    ]
