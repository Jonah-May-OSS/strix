"""Private pipes between the authenticated viewer and local Rust reporting tools."""

from __future__ import annotations

import atexit
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any


def executable(name: str, setting: str) -> Path | None:
    configured = os.environ.get(setting)
    filename = f"{name}.exe" if os.name == "nt" else name
    if configured:
        binary = Path(configured)
    else:
        packaged = Path(__file__).resolve().parents[2] / "bin" / filename
        binary = packaged if packaged.is_file() else Path(sys.executable).with_name(filename)
    return binary if binary.is_absolute() and binary.is_file() else None


def _environment() -> dict[str, str]:
    return {
        key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ
    }


def run_native(command: list[str], data: bytes | None = None) -> bytes:
    # Pass an explicit request on stdin. Never inherit other service credentials.
    return subprocess.run(  # noqa: S603 - trusted absolute path, no shell
        command,
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_environment(),
        timeout=30 if data is None else 120,
        check=True,
    ).stdout


def terminal_history(
    root: Path, limit: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, bool]:
    """Read saved terminal events through the same trusted binary as the viewer."""
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    try:
        raw = run_native([str(binary), "tui-history", str(root.absolute()), str(limit)])
        agents, events, skipped, instruction = json.loads(raw)
    except (OSError, subprocess.SubprocessError, ValueError):
        # Unavailable history should not prevent the terminal from opening.
        return [], [], 0, False
    return agents, events, skipped, instruction


def saved_data(root: Path, kind: str) -> bytes:
    """Return an authorized snapshot as JSON without loading it into Python objects."""
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    try:
        return run_native([str(binary), "viewer-data", kind, str(root.absolute())])
    except subprocess.SubprocessError as exc:
        raise ValueError("Report unavailable") from exc


def _relay(args: list[str], payload: dict[str, Any]) -> dict[str, Any]:
    from strix.interface.viewer import auth  # noqa: PLC0415

    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")

    mode = os.getenv("STRIX_REQUIRE_PQC", "0")
    url = auth.relay_url()
    if mode not in {"0", "1"} or not url.startswith("https://"):
        raise auth.RelayError("strict_tls_unavailable" if mode != "0" else "unavailable")
    request = json.dumps({**payload, "app_url": url, "strict": mode == "1"}).encode()
    try:
        raw = run_native([str(binary), *args], request)
        result = json.loads(raw)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # Delivery may already have happened. Do not retry automatically.
        raise auth.RelayError("unavailable") from exc
    if not isinstance(result, dict):
        raise auth.RelayError("unavailable")
    error = result.get("error")
    if args[0] == "deliver" and error == "pdf_generation_failed":
        raise ValueError("Native rendering failed")
    if error:
        raise auth.RelayError(str(error))
    return result


def viewer_relay(**action: str) -> dict[str, Any]:
    from strix.interface.viewer import auth  # noqa: PLC0415

    try:
        result = _relay(["viewer-relay"], {"action": action})
    except FileNotFoundError as exc:
        raise auth.RelayError("unavailable") from exc
    if result.get("ok") is not True:
        raise auth.RelayError("unavailable")
    return result


def deliver_report(run_dir: Path, token: str) -> tuple[str, str]:
    """Send once after the viewer has authorized this completed run."""
    from strix.interface.viewer import auth  # noqa: PLC0415

    result = _relay(["deliver", str(run_dir.absolute()), "--submit"], {"token": token})
    password, filename = result.get("password"), result.get("filename")
    if not isinstance(password, str) or len(password) != 32 or not isinstance(filename, str):
        raise auth.RelayError("unavailable")
    return password, filename


class _Deadline:
    """Watch one serialized pipe without starting a new thread on each call."""

    def __init__(self, child: subprocess.Popen[bytes]) -> None:
        self.condition = threading.Condition()
        self.deadline: float | None = None
        self.closed = False
        threading.Thread(target=self._watch, args=(child,), daemon=True).start()

    def _watch(self, child: subprocess.Popen[bytes]) -> None:
        with self.condition:
            while not self.closed:
                if self.deadline is None:
                    self.condition.wait()
                elif (remaining := self.deadline - time.monotonic()) > 0:
                    self.condition.wait(remaining)
                else:
                    child.kill()
                    return

    def arm(self, seconds: float | None) -> None:
        with self.condition:
            self.deadline = None if seconds is None else time.monotonic() + seconds
            self.condition.notify()

    def close(self) -> None:
        with self.condition:
            self.closed = True
            self.condition.notify()


class _ReportPipe:
    """Serialize requests to a single private reporter command."""

    def __init__(self, command: str) -> None:
        self.command = command
        self.binary: Path | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.lock = threading.Lock()
        self.timer: _Deadline | None = None

    def _stop(self) -> None:
        if self.timer is not None:
            self.timer.close()
            self.timer = None
        child, self.process = self.process, None
        if child is not None:
            with child:
                child.kill()

    def close(self) -> None:
        with self.lock:
            self._stop()

    def exchange(self, binary: Path, request: bytes, *, timeout: float = 30) -> bytes:
        with self.lock:
            if self.process is not None and (
                self.binary != binary or self.process.poll() is not None
            ):
                self._stop()
            if self.process is None:
                self.binary = binary
                self.process = subprocess.Popen(  # noqa: S603 - trusted native reporter
                    [str(binary), self.command],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=_environment(),
                )
                self.timer = _Deadline(self.process)
            child = self.process
            if child.stdin is None or child.stdout is None or self.timer is None:
                self._stop()
                raise ValueError("Missing report pipes")
            timer = self.timer
            timer.arm(timeout)
            try:
                child.stdin.write(request)
                child.stdin.write(b"\n")
                child.stdin.flush()
                line = child.stdout.readline()
            except OSError:
                self._stop()
                raise
            finally:
                timer.arm(None)
            if not line.endswith(b"\n"):
                self._stop()
                raise ValueError("Incomplete reporter response")
            return line


class ReportReader:
    """Serialize read-only queries over one private pipe and reuse the Rust index."""

    def __init__(self) -> None:
        self.binary = executable("strix-report", "STRIX_REPORT_BIN")
        self.pipe = _ReportPipe("viewer-pages")

    def close(self) -> None:
        self.pipe.close()

    def page(
        self, root: Path, page: int, selected: str | None, previous: str | None
    ) -> tuple[str, bytes | None]:
        return self._read(root, previous, page=page, selected=selected)

    def snapshot(self, root: Path, kind: str, previous: str | None) -> tuple[str, bytes | None]:
        return self._read(root, previous, kind=kind)

    def _read(self, root: Path, previous: str | None, **query: object) -> tuple[str, bytes | None]:
        """Return the Rust validator and serialized body without decoding the report."""
        if self.binary is None:
            raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
        request = json.dumps(
            {"root": str(root.absolute()), "conditional": True, "previous": previous, **query}
        )
        frame = self.pipe.exchange(self.binary, request.encode())
        tag, separator, body = frame.removesuffix(b"\n").partition(b"\t")
        if not separator or not re.fullmatch(rb'"[0-9a-f]{16}"', tag):
            self.close()
            raise ValueError("Invalid report validator")
        validator = tag.decode("ascii")
        if not body and previous == validator:
            return validator, None
        ends = (b"[", b"]") if query.get("kind") == "vulnerabilities" else (b"{", b"}")
        if not body.startswith(ends[0]) or not body.endswith(ends[1]):
            self.close()
            raise ValueError("Invalid report response")
        return validator, body


_stats_pipe = _ReportPipe("terminal-stats")
atexit.register(_stats_pipe.close)


def terminal_stats(binary: str, payload: bytes) -> bytes:
    return _stats_pipe.exchange(Path(binary), payload)
