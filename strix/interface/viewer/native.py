"""Private pipes between the authenticated viewer and local Rust reporting tools."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def executable(name: str, setting: str) -> Path | None:
    configured = os.environ.get(setting)
    filename = f"{name}.exe" if os.name == "nt" else name
    binary = Path(configured) if configured else Path(sys.executable).with_name(filename)
    return binary if binary.is_absolute() and binary.is_file() else None


def run_native(command: list[str], data: bytes | None = None) -> bytes:
    # Pass an explicit request on stdin. Never inherit other service credentials.
    environment = {
        key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ
    }
    return subprocess.run(  # noqa: S603 - trusted absolute path, no shell
        command,
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=environment,
        timeout=30 if data is None else 120,
        check=True,
    ).stdout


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
