"""Isolate private file requests and reuse a read-only display worker."""

from __future__ import annotations

import atexit
import json
import subprocess
from typing import Any

from strix.interface.viewer.native import _ReportPipe, executable, run_native


_display = _ReportPipe("display-policy")
atexit.register(_display.close)


def local_policy(operation: str, **fields: object) -> Any:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install the matching strix-report or set STRIX_REPORT_BIN")
    try:
        payload = json.dumps({"operation": operation, **fields}, allow_nan=False).encode()
        if operation in {"settings", "private", "link"}:
            response = run_native([str(binary), "local-policy"], payload, timeout=10)
        else:
            response = _display.exchange(binary, payload, timeout=10)
        result = json.loads(response)
    except (ValueError, subprocess.SubprocessError) as exc:
        raise OSError(f"Local {operation} operation failed") from exc
    if isinstance(result, dict) and "local_error" in result:
        raise OSError(result["local_error"])
    return result
