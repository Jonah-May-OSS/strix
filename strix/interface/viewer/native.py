"""Private pipes between the authenticated viewer and local Rust reporting tools."""

from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, Literal, overload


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


def run_native(
    command: list[str], data: bytes | None = None, *, timeout: float | None = None
) -> bytes:
    # Pass an explicit request on stdin. Never inherit other service credentials.
    return subprocess.run(  # noqa: S603 - trusted absolute path, no shell
        command,
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_environment(),
        timeout=timeout if timeout is not None else (30 if data is None else 120),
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


AUTH_PATH = Path.home() / ".strix" / "viewer-auth.json"


class RelayError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class InvalidFormError(RelayError):
    """The native worker rejected the form before any network request."""


def relay_url() -> str:
    from strix.config.loader import load_settings  # noqa: PLC0415

    return load_settings().viewer.app_url.rstrip("/")


def _relay(args: list[str], payload: dict[str, Any]) -> dict[str, Any]:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")

    mode = os.getenv("STRIX_REQUIRE_PQC", "0")
    url = relay_url()
    if mode not in {"0", "1"} or not url.startswith("https://"):
        raise RelayError("strict_tls_unavailable" if mode != "0" else "unavailable")
    try:
        request = json.dumps(
            {**payload, "app_url": url, "strict": mode == "1"}, ensure_ascii=False
        ).encode()
        raw = run_native([str(binary), *args], request)
        result = json.loads(raw)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # Delivery may already have happened. Do not retry automatically.
        raise RelayError("unavailable") from exc
    if not isinstance(result, dict):
        raise RelayError("unavailable")
    error = result.get("error")
    if args[0] == "deliver" and error == "pdf_generation_failed":
        raise ValueError("Native rendering failed")
    if error:
        raise RelayError(str(error))
    return result


def viewer_relay(**action: str) -> dict[str, Any]:
    verify = action["kind"] == "verify"
    if verify:
        action["auth_path"] = str(AUTH_PATH)
    try:
        result = _relay(["viewer-relay"], {"action": action})
    except FileNotFoundError as exc:
        raise RelayError("unavailable") from exc
    invalid = result.get("invalid_form")
    if invalid in ("invalid_email", "invalid_message", "invalid_code"):
        raise InvalidFormError(invalid)
    if result.get("ok") is not True:
        raise RelayError("unavailable")
    if not verify:
        return {"ok": True}
    email = result.get("email")
    if not isinstance(email, str) or not email:
        raise RelayError("unavailable")
    return {"verified": True, "email": email}


def deliver_report(run_dir: Path) -> tuple[str, str]:
    """Send once after the viewer has authorized this completed run."""
    result = _relay(["deliver", str(run_dir.absolute()), "--submit"], {"auth_path": str(AUTH_PATH)})
    password, filename = result.get("password"), result.get("filename")
    if not isinstance(password, str) or len(password) != 32 or not isinstance(filename, str):
        raise RelayError("unavailable")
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


def _asset_frame(line: bytes, stream: IO[bytes]) -> tuple[str, bytes]:
    mime, _, size = line.rstrip(b"\n").partition(b"\t")
    if not size.isdigit() or not 0 < int(size) <= 16 * 1024 * 1024:
        raise ValueError("Invalid asset frame")
    data = stream.read(int(size))
    if len(data) != int(size):
        raise OSError("Truncated asset frame")
    return mime.decode("ascii"), data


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

    @overload
    def exchange(
        self, binary: Path, request: bytes, *, timeout: float = 30, asset: Literal[False] = False
    ) -> bytes: ...

    @overload
    def exchange(
        self, binary: Path, request: bytes, *, timeout: float = 30, asset: Literal[True]
    ) -> tuple[str, bytes]: ...

    def exchange(
        self, binary: Path, request: bytes, *, timeout: float = 30, asset: bool = False
    ) -> bytes | tuple[str, bytes]:
        with self.lock:
            if self.process is not None and (
                self.binary != binary or self.process.poll() is not None
            ):
                self._stop()
            if self.process is None:
                self.binary = binary
                env = _environment()
                if self.command == "run-records":
                    # Resolve locally, never accept a program name from a saved run.
                    git = shutil.which("git")
                    if git and Path(git).is_absolute():
                        env["STRIX_LOCAL_GIT"] = git
                self.process = subprocess.Popen(  # noqa: S603 - trusted native reporter
                    [str(binary), self.command],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=env,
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
                if asset:
                    return _asset_frame(line, child.stdout)
            except (ValueError, OSError):
                self._stop()
                raise
            finally:
                timer.arm(None)
            if not line.endswith(b"\n"):
                self._stop()
                raise ValueError("Incomplete reporter response")
            return line


class DocumentError(ValueError):
    """The saved document request was rejected before reading a file."""

    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__("invalid page" if status == 400 else "unknown endpoint")


class ReportReader:
    """Serialize read-only queries over one private pipe and reuse the Rust index."""

    def __init__(self) -> None:
        self.binary = executable("strix-report", "STRIX_REPORT_BIN")
        self.pipe = _ReportPipe("viewer-pages")

    def close(self) -> None:
        self.pipe.close()

    def asset(self, path: str) -> tuple[str, bytes]:
        if self.binary is None:
            raise FileNotFoundError("Install the matching strix-report")
        request = b"asset\t" + json.dumps(path).encode()
        return self.pipe.exchange(self.binary, request, asset=True)

    def directory(self, default: Path, name: str | None) -> Path | None:
        if not name:
            return default
        if self.binary is None:
            return None
        request = b"directory\t" + json.dumps([str(default.absolute().parent), name]).encode()
        try:
            path = json.loads(self.pipe.exchange(self.binary, request))
        except (OSError, ValueError):
            return None
        return Path(path) if isinstance(path, str) else None

    def page(
        self, root: Path, page: int, selected: str | None, previous: str | None
    ) -> tuple[str, bytes | None]:
        return self._read(root, previous, page=page, selected=selected)

    def snapshot(self, root: Path, kind: str, previous: str | None) -> tuple[str, bytes | None]:
        return self._read(root, previous, kind=kind)

    def document(
        self, root: Path, path: str, query: dict[str, list[str]], previous: str | None
    ) -> tuple[str, bytes | None]:
        """Forward only document selectors, never cookies, tokens or URL query text."""
        if self.binary is None:
            raise FileNotFoundError("Install the matching strix-report")
        selectors = {key: query[key][0] for key in ("page", "selected", "viewer") if query.get(key)}
        request = json.dumps(
            {"root": str(root.absolute()), "path": path, "previous": previous, **selectors}
        )
        frame = self.pipe.exchange(self.binary, b"browser\t" + request.encode())
        if frame in (b"error\t400\n", b"error\t404\n"):
            raise DocumentError(int(frame.split(b"\t")[1]))
        return self._decode(frame, previous, path == "/api/vulnerabilities")

    def running(self, root: Path) -> bool:
        """Keep controls read-only if the saved state cannot be verified."""
        try:
            _, data = self.snapshot(root, "runtime", None)
        except (OSError, ValueError):
            return False
        return data == b'{"running":true}'

    def _read(self, root: Path, previous: str | None, **query: object) -> tuple[str, bytes | None]:
        """Return the Rust validator and serialized body without decoding the report."""
        if self.binary is None:
            raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
        if query.get("kind") == "transcript":
            from strix.interface.tui.approval_history import transcript_frame  # noqa: PLC0415

            frame = transcript_frame(root, previous)
        else:
            request = json.dumps(
                {"root": str(root.absolute()), "conditional": True, "previous": previous, **query}
            )
            frame = self.pipe.exchange(self.binary, request.encode())
        return self._decode(frame, previous, query.get("kind") == "vulnerabilities")

    def _decode(self, frame: bytes, previous: str | None, array: bool) -> tuple[str, bytes | None]:
        tag, separator, body = frame.removesuffix(b"\n").partition(b"\t")
        if not separator or not re.fullmatch(rb'"[0-9a-f]{16}"', tag):
            self.close()
            raise ValueError("Invalid report validator")
        validator = tag.decode("ascii")
        if not body and previous == validator:
            return validator, None
        ends = (b"[", b"]") if array else (b"{", b"}")
        if not body.startswith(ends[0]) or not body.endswith(ends[1]):
            self.close()
            raise ValueError("Invalid report response")
        return validator, body


_stats_pipe = _ReportPipe("terminal-stats")
atexit.register(_stats_pipe.close)


def terminal_stats(binary: str, payload: bytes) -> bytes:
    return _stats_pipe.exchange(Path(binary), payload)


_auth_pipe = _ReportPipe("viewer-auth")
atexit.register(_auth_pipe.close)


def _auth_request(operation: str) -> dict[str, Any]:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise RelayError("unavailable")
    request = json.dumps({"op": operation, "path": str(AUTH_PATH)}).encode()
    try:
        reply = json.loads(_auth_pipe.exchange(binary, request))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise RelayError("unavailable") from exc
    if not isinstance(reply, dict) or "error" in reply:
        raise RelayError("unavailable")
    return reply


def auth_status() -> dict[str, Any]:
    """Fail closed and expose only the fields used in the browser."""
    try:
        state = _auth_request("status")
    except RelayError:
        return {"verified": False, "email": None}
    email = state.get("email")
    if not isinstance(email, str) or not email:
        return {"verified": False, "email": None}
    return {"verified": state.get("verified") is True, "email": email}


def is_verified() -> bool:
    return auth_status()["verified"] is True


def forget() -> None:
    if _auth_request("forget").get("ok") is not True:
        raise RelayError("unavailable")
