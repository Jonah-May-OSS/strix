"""Exercise the installed reporting entry point without importing the application runtime."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from strix.interface.entrypoint import run_view
from strix.interface.viewer import native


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
    assert cli("report", "viewer-relay").returncode == 2
    assert cli("report", "viewer-auth").returncode == 2
    assert cli("report", "publish-artifact", "findings", root, "--replace").returncode == 2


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


def test_viewer_relay_rejects_invalid_input_without_exposing_private_fields() -> None:
    binary = os.environ["STRIX_REPORT_BIN"]
    action = {"kind": "feedback", "email": "example@example.invalid", "message": "private sample"}
    payload = {"app_url": "http://example.invalid", "strict": True, "action": action}
    command = [binary, "viewer-relay"]
    result = native.run_native(command, json.dumps(payload).encode())
    assert json.loads(result) == {"error": "unavailable"}
    for invalid in (b"{}", b"x" * 65537, json.dumps({**payload, "extra": True}).encode()):
        with pytest.raises(subprocess.CalledProcessError):
            native.run_native(command, invalid)


def test_packaged_binary_precedes_sibling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STRIX_REPORT_BIN", raising=False)
    monkeypatch.setattr(native, "__file__", str(tmp_path / "strix/interface/viewer/native.py"))
    name = "strix-report.exe" if os.name == "nt" else "strix-report"
    binary = tmp_path / "strix/bin" / name
    binary.parent.mkdir(parents=True)
    binary.touch()
    assert native.executable("strix-report", "STRIX_REPORT_BIN") == binary


def test_run_record_worker_is_not_a_public_report_command() -> None:
    assert cli("report", "run-records", data=b"read\t{}\n").returncode == 2
    assert cli("report", "private-history", data=b"{}\n").returncode == 2
    assert cli("report", "display-policy", data=b"{}\n").returncode == 2
    assert cli("report", "local-policy", data=b"{}\n").returncode == 2
    assert cli("report", "wallet-bridge", data=b"{}\n").returncode == 2
    assert cli("report", "update-download", data=b"{}\n").returncode == 2
    assert cli("report", "update-metadata", data=b"{}\n").returncode == 2
    assert cli("report", "analytics-submit", data=b"{}\n").returncode == 2
    assert cli("report", "cli-identity", data=b"{}\n").returncode == 2


def test_reuse_native_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "read_text", lambda *_: pytest.fail("Python parsed findings"))
    path = tmp_path / "vulnerabilities.json"
    path.write_text('[{"id":"a","title":"Inventory","severity":"high"}]')
    cache = native.ReportReader()
    try:
        tag, summary = cache.page(tmp_path, 0, None, None)
        assert summary and json.loads(summary)["counts"]["high"] == 1
        assert cache.page(tmp_path, 0, None, tag) == (tag, None)
        _, page = cache.page(tmp_path, 1, "a", None)
        assert page and json.loads(page)["detail"]["title"] == "Inventory"
        path.write_text("[]")
        _, page = cache.page(tmp_path, 1, "a", None)
        assert page and json.loads(page)["total"] == 0
    finally:
        cache.close()


def test_ticket_dispatch_is_scoped_and_requires_the_reporter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert cli("ticket", "deliver", "sample", "--submit").returncode == 2
    assert cli("ticket", "github", "--help").returncode == 0
    monkeypatch.setenv("STRIX_REPORT_BIN", "unavailable")
    result = cli("ticket", "github", "sample", "item", "--repo", "org/demo")
    assert result.returncode == 1
    assert b"STRIX_REPORT_BIN" in result.stderr


@pytest.mark.parametrize("alias", ["completion", "completions"])
def test_shell_dispatch_skips_interactive_runtime(alias: str) -> None:
    result = cli(alias, "--candidates", "cloud", "work")
    assert result.returncode == 0
    assert result.stdout.splitlines() == [b"workspace", b"workspaces"]
    assert not result.stderr


def test_history_loads_without_live_sdk_or_server(tmp_path: Path) -> None:
    state = tmp_path / ".state"
    state.mkdir()
    (state / "agents.json").write_text('{"statuses":{"root":"completed"}}', encoding="utf-8")
    (tmp_path / "run.json").write_text('{"user_instruction":"Review"}', encoding="utf-8")
    script = """
import sys
from pathlib import Path
for blocked in ["agents", "strix.tools.mcp", "strix.interface.tui.backend.server",
                "strix.interface.tui.backend.controller", "litellm"]:
    sys.modules[blocked] = None
from strix.interface.tui.backend.live_view import TuiLiveView
view = TuiLiveView()
view.hydrate_from_run_dir(Path(sys.argv[1]))
assert view.events[0]["data"]["content"] == "Review"
"""
    subprocess.run(  # noqa: S603 - local fixture in a fresh interpreter
        [sys.executable, "-c", script, str(tmp_path)], check=True, timeout=20
    )


def test_view_help_without_application_runtime() -> None:
    help_text = cli("view", "--help")
    assert help_text.returncode == 0
    assert b"--host HOST" in help_text.stdout
    assert b"0.0.0.0" in help_text.stdout
    assert cli("view", "--port", "70000").returncode == 2
    assert cli("report", "viewer-launch").returncode == 2


def test_native_view_handoff_and_shutdown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_TELEMETRY", "0")
    monkeypatch.setitem(sys.modules, "strix.telemetry", None)
    root = tmp_path / "strix_runs" / "example"
    root.mkdir(parents=True)
    (root / "run.json").write_text('{"status":"completed","end_time":"now"}')
    opened = []

    def interrupt(url: str) -> bool:
        opened.append(urlsplit(url))
        raise KeyboardInterrupt

    monkeypatch.setattr(webbrowser, "open", interrupt)
    assert run_view(["example"]) == 0
    assert len(opened) == 1
    assert opened[0].hostname == "127.0.0.1"
    assert opened[0].query.startswith("token=")
    assert cli("report", "viewer-serve").returncode == 2


def test_saved_report_state_does_not_load_model_or_network_clients(tmp_path: Path) -> None:
    run = tmp_path / "test"
    run.mkdir()
    record = {
        "run_name": "test",
        "llm_usage": {
            "requests": 1,
            "cost": 1.2,
            "input_tokens": 45,
            "agents": [{"agent_id": "a", "input_tokens": 45, "estimated_cost": 1.2}],
        },
    }
    (run / "run.json").write_text(json.dumps(record), encoding="utf8")
    script = """
import sys
from pathlib import Path
for blocked in ["agents","litellm","openai","requests","httpx","strix.telemetry"]:
    sys.modules[blocked]=None
from strix.report.state import ReportState
state=ReportState("test")
state._run_dir=Path(sys.argv[1])
state.hydrate_from_run_dir()
assert state.get_total_llm_usage()["input_tokens"]==45
assert state.get_total_llm_cost()==1.2
assert state.get_process_llm_usage()["requests"]==0
"""
    subprocess.run(  # noqa: S603 - isolated local fixture
        [sys.executable, "-c", script, str(run)],
        check=True,
        timeout=20,
        env={
            **{k: v for k, v in os.environ.items() if not k.endswith("_COST_PER_MTOK")},
            "STRIX_LLM": "local/unpriced",
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
        },
    )
