"""Exercise the offline Rich bridge against the packaged display worker."""

from __future__ import annotations

import io
import os
import subprocess
import sys
from typing import Any

import pytest
from rich.console import Console

from strix.interface.cloud import render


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


@pytest.mark.parametrize("width", [72, 160])
def test_layout_metadata_does_not_carry_private_values(
    monkeypatch: pytest.MonkeyPatch, width: int
) -> None:
    captured = []
    native = render.local_policy

    def record(operation: str, **fields: object) -> Any:
        captured.append((operation, fields))
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", record)
    output = io.StringIO()
    console = Console(file=output, width=width, force_terminal=False)
    render.emit(
        console,
        {"id": "doc", "command": "example private value", "user_id": "hidden"},
        as_json=False,
    )
    render.emit(console, [{"name": "private value", "id": "long-" + "a" * 80}], as_json=False)
    assert "private value" in output.getvalue()
    assert "private value" not in repr(captured)
    assert "hidden" not in output.getvalue()
    assert "Copyable selectors" in output.getvalue()


def test_machine_output_does_not_start_display_worker(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        render, "local_policy", lambda *_a, **_kw: pytest.fail("unexpected display IPC")
    )
    render.emit(Console(), {"title": "sample"}, as_json=True)
    assert "sample" in capsys.readouterr().out


def test_nested_rendering_keeps_values_local(monkeypatch: pytest.MonkeyPatch) -> None:
    native = render.local_policy

    def verify(operation: str, **fields: object) -> Any:
        assert "private prose" not in repr(fields)
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", verify)
    assert (
        render._nested_summary([{"title": "private prose", "severity": "high"}])
        == "1 item(s)\n- high: private prose"
    )
    assert (
        render._nested_summary({"firstValue": "private prose", "nested": {}})
        == "first value: private prose\n… 1 more field(s)"
    )
    assert render._nested_summary(list(range(13))).endswith("11, … 1 more")


def test_summary_plan_excludes_values_and_unrelated_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    native = render.local_policy

    def capture(operation: str, **fields: Any) -> Any:
        calls.append((operation, fields))
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", capture)
    rows = [{"id": "private record"}]
    plan, selected = render._presentation(
        {
            "data": {
                "items": rows,
                "meta": {"page": 1, "total_pages": 2, "token": "private metadata"},
            },
            "note": "private note",
        },
        "GET /vulnerabilities",
    )
    assert selected is rows
    assert "--page 2" in plan["pagination"]
    assert len(calls) == 1
    assert "private" not in repr(calls)
    assert render._presentation([{"id": "a"}, "x"], None)[1] is None
