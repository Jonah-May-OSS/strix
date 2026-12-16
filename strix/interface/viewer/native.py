"""Private pipes between the authenticated viewer and local Rust reporting tools."""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path


def executable(name: str, setting: str) -> Path | None:
    configured = os.environ.get(setting)
    filename = f"{name}.exe" if os.name == "nt" else name
    binary = Path(configured) if configured else Path(sys.executable).with_name(filename)
    return binary if binary.is_absolute() and binary.is_file() else None


def run_native(command: list[str], data: bytes | None = None) -> bytes:
    # No tracker tokens, relay credentials or user-supplied PDF password are needed.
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


def encrypted_report(run_dir: Path, run_name: str) -> tuple[bytes, str, str]:
    """Keep encryption offline. Never transmit output from a failed native process."""
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        from strix.interface.viewer.report_pdf import build_encrypted_report  # noqa: PLC0415

        return build_encrypted_report(run_dir)

    password = secrets.token_urlsafe(24)
    body = run_native(
        [str(binary), "pdf", "--password-stdin", str(run_dir.absolute()), "-o", "-"],
        password.encode("ascii"),
    )
    if (
        not body.startswith(b"%PDF-")
        or b"/Encrypt" not in body[-4096:]
        or not body.rstrip().endswith(b"%%EOF")
    ):
        raise ValueError("Invalid native encrypted report")
    return body, password, f"strix-report-{run_name}.pdf"
