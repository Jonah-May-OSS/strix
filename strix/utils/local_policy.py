"""Isolate private file requests and reuse a read-only display worker."""

from __future__ import annotations

import atexit
import json
import os
import subprocess
from typing import TYPE_CHECKING, Any, cast

from strix.interface.viewer.native import _ReportPipe, executable, run_native


if TYPE_CHECKING:
    from pathlib import Path


_display = _ReportPipe("display-policy")
atexit.register(_display.close)


def local_policy(operation: str, **fields: object) -> Any:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install the matching strix-report or set STRIX_REPORT_BIN")
    try:
        payload = json.dumps({"operation": operation, **fields}, allow_nan=False).encode()
        if operation in {"first_run", "settings", "profile", "link", "environment", "wallet"}:
            response = run_native([str(binary), "local-policy"], payload, timeout=10)
        else:
            response = _display.exchange(binary, payload, timeout=10)
        result = json.loads(response)
    except (ValueError, subprocess.SubprocessError) as exc:
        raise OSError(f"Local {operation} operation failed") from exc
    if isinstance(result, dict) and "local_error" in result:
        raise OSError(result["local_error"])
    return result


def process_environment(child: str) -> dict[str, str]:
    """Apply a native environment plan without passing any values to the worker."""
    items = list(os.environ.items())
    # POSIX may expose undecodable bytes via surrogateescape. Preserve original names.
    keys = [key.encode("utf-8", "replace").decode() for key, _ in items]
    plan = local_policy("environment", child=child, keys=keys)
    result = {}
    for (key, value), dest in zip(items, plan, strict=True):
        if dest is True:
            result[key] = value
        elif isinstance(dest, str) and child == "restart":
            result[dest] = value
        elif dest is not None:
            raise ValueError("Invalid environment plan")
    return result


def profile(path: Path, action: str, **fields: object) -> dict[str, Any] | None:
    if action == "read" and not path.exists():
        return None
    result = local_policy("profile", path=str(path.absolute()), data={"action": action, **fields})
    return cast("dict[str, Any]", result["record"]) if result else None
