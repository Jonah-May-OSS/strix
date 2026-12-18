"""Exercise the offline Rich bridge against the packaged display worker."""

from __future__ import annotations

import os
import subprocess
import sys


def test_display_and_help_avoid_http_imports() -> None:
    probe = """
import sys
for name in ("requests", "httpx", "strix.interface.cloud.runner","strix.interface.platform_cli"):
    sys.modules[name]=None
from strix.interface.cloud import render, run_cloud
assert run_cloud(["--help","--json"])==0
assert render._presentation({"items":[{"name":"one"}]},None)[1]==[{"name":"one"}]
"""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env={**os.environ, "STRIX_TELEMETRY": "0"},
    )
    assert result.returncode == 0, result.stderr
    assert "resource_commands" in result.stdout
