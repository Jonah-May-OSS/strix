"""Exercise the installed reporting entry point without importing the application runtime."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest

from strix.interface.viewer import findings, native


if TYPE_CHECKING:
    from pathlib import Path


pytestmark = pytest.mark.skipif(not os.getenv("STRIX_REPORT_BIN"), reason="needs native reporter")


def cli(*args: str, data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    script = """
import sys
for blocked in ["requests","litellm","reportlab","pypdf","strix.interface.main","strix.agents"]:
    sys.modules[blocked] = None
from strix.interface.entrypoint import main
main()
"""
    env = os.environ.copy()
    for name in ("GITHUB_TOKEN", "JIRA_EMAIL", "JIRA_API_TOKEN"):
        env.pop(name, None)
    return subprocess.run(  # noqa: S603 - local CLI probe
        [sys.executable, "-c", script, *args],
        input=data,
        capture_output=True,
        env=env,
        timeout=20,
        check=False,
    )


def test_installed_report(tmp_path: Path) -> None:
    (tmp_path / "vulnerabilities.json").write_text('[{"id":"item","title":"Inventory"}]')
    root = str(tmp_path)
    summary = cli("report", "summary", root)
    assert summary.returncode == 0
    assert json.loads(summary.stdout)["low"] == 1
    bundle = tmp_path / "exported"
    assert cli("report", "export", "bundle", root, "-o", str(bundle)).returncode == 0
    assert (bundle / "vulnerabilities/item.md").is_file()
    pdf = cli("report", "pdf", root, "--password-stdin", "-o", "-", data=b"fixture-password")
    assert pdf.returncode == 0
    assert pdf.stdout.startswith(b"%PDF") and b"/Encrypt" in pdf.stdout
    assert cli("report", "deliver", root, "--submit").returncode == 2


@pytest.mark.parametrize(
    "options",
    [
        ["github", "--repo", "example/demo"],
        ["jira", "--site", "example.atlassian.net", "--project", "OPS"],
    ],
)
def test_ticket_matches_rust_preview(tmp_path: Path, options: list[str]) -> None:
    (tmp_path / "vulnerabilities.json").write_text(
        '[{"id":"item","title":"Résumé"}]', encoding="utf8"
    )
    args = [*options, str(tmp_path), "item"]
    ticket = cli("ticket", *args)
    direct = cli("report", *args)
    assert ticket.returncode == direct.returncode == 0
    assert ticket.stdout == direct.stdout
    digest = hashlib.sha256(ticket.stdout.rstrip()).hexdigest().encode()
    assert ticket.stderr.split()[-1] == direct.stderr.split()[-1] == digest
    changed = cli("ticket", *args, "--submit", "0" * 64)
    assert changed.returncode and b"mismatch" in changed.stderr


def test_packaged_binary_precedes_sibling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_REPORT_BIN", raising=False)
    monkeypatch.setattr(native, "__file__", str(tmp_path / "strix/interface/viewer/native.py"))
    name = "strix-report.exe" if os.name == "nt" else "strix-report"
    binary = tmp_path / "strix/bin" / name
    binary.parent.mkdir(parents=True)
    binary.touch()
    assert native.executable("strix-report", "STRIX_REPORT_BIN") == binary


def test_reuse_native_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(findings, "_objects", lambda *_: pytest.fail("Python parsed findings"))
    path = tmp_path / "vulnerabilities.json"
    path.write_text('[{"id":"a","title":"Inventory","severity":"high"}]')
    cache = findings.Findings()
    try:
        assert cache.counts(tmp_path)["high"] == 1
        _, page = cache.page(tmp_path, 1, "a", None)
        assert page and page["detail"]["title"] == "Inventory"
        path.write_text("[]")
        _, page = cache.page(tmp_path, 1, "a", None)
        assert page and page["total"] == 0
    finally:
        cache.close()
