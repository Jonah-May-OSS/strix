"""Private pipes between the authenticated viewer and local Rust reporting tools."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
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


def saved_data(root: Path, kind: str) -> bytes | None:
    """Return an authorized snapshot as JSON without loading it into Python objects."""
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        return None
    try:
        return run_native([str(binary), "viewer-data", kind, str(root.absolute())])
    except subprocess.SubprocessError as exc:
        raise ValueError("Report unavailable") from exc


def deliver_report(run_dir: Path, token: str, run_name: str, target: str) -> tuple[str, str]:
    """Send once after the viewer has authorized this completed run."""
    from strix.interface.viewer import auth  # noqa: PLC0415

    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        from strix.interface.viewer.report_pdf import build_encrypted_report  # noqa: PLC0415

        body, secret, name = build_encrypted_report(run_dir)
        auth.report_send(token, body, name, run_name, target)
        return secret, name

    mode = os.getenv("STRIX_REQUIRE_PQC", "0")
    url = auth.relay_url()
    if mode not in {"0", "1"} or not url.startswith("https://"):
        raise auth.RelayError("strict_tls_unavailable" if mode != "0" else "unavailable")
    request = json.dumps({"token": token, "app_url": url, "strict": mode == "1"}).encode()
    try:
        raw = run_native([str(binary), "deliver", str(run_dir.absolute()), "--submit"], request)
        result = json.loads(raw)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # Delivery may already have happened. Never retry via the Python sender.
        raise auth.RelayError("unavailable") from exc
    if not isinstance(result, dict):
        raise auth.RelayError("unavailable")
    error = result.get("error")
    if error == "pdf_generation_failed":
        raise ValueError("Native rendering failed")
    if error:
        raise auth.RelayError(str(error))
    password, filename = result.get("password"), result.get("filename")
    if not isinstance(password, str) or len(password) != 32 or not isinstance(filename, str):
        raise auth.RelayError("unavailable")
    return password, filename


class ReportPages:
    """Serialize read-only queries over one private pipe and reuse the Rust index."""

    def __init__(self, binary: Path) -> None:
        self.binary = binary
        self.process: subprocess.Popen[bytes] | None = None
        self.lock = threading.Lock()

    def _stop(self) -> None:
        child, self.process = self.process, None
        if child is not None:
            with child:
                child.kill()

    def close(self) -> None:
        with self.lock:
            self._stop()

    def read(self, root: Path, page: int, selected: str | None) -> dict[str, Any]:
        request = json.dumps({"root": str(root.absolute()), "page": page, "selected": selected})
        with self.lock:
            if self.process is None:
                self.process = subprocess.Popen(  # noqa: S603 - trusted native reporter
                    [str(self.binary), "viewer-pages"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    env=_environment(),
                )
            child = self.process
            if child.stdin is None or child.stdout is None:
                self._stop()
                raise ValueError("Missing viewer pipes")
            timer = threading.Timer(30, child.kill)
            timer.daemon = True
            timer.start()
            try:
                child.stdin.write(request.encode() + b"\n")
                child.stdin.flush()
                result = json.loads(child.stdout.readline())
            except (ValueError, OSError):
                self._stop()
                raise
            finally:
                timer.cancel()
            if not isinstance(result, dict) or not isinstance(result.get("counts"), dict):
                self._stop()
                raise ValueError("Invalid findings response")  # noqa: TRY004 - invalid wire format
            return result
