"""Exercise the offline Rich bridge against the packaged display worker."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from typing import Any

import pytest
from rich.console import Console

from strix.interface import terminal_text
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

    requests = []

    def verify(operation: str, **fields: object) -> Any:
        requests.append(operation)
        assert "private prose" not in repr(fields)
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", verify)
    output = io.StringIO()
    console = Console(file=output, width=160, force_terminal=False)
    render.emit(
        console,
        {
            "rows": [{"title": "private prose", "severity": "high"}],
            "object": {"firstValue": "private prose", "nested": {}},
            "numbers": list(range(13)),
        },
        as_json=False,
    )
    text = output.getvalue()
    assert requests.count("previews") == 1
    assert "high: private prose" in text
    assert "first value: private prose" in text
    assert "11, … 1 more" in text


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


def test_analytics_and_account_values_remain_local(monkeypatch: pytest.MonkeyPatch) -> None:
    native = render.local_policy

    def verify(operation: str, **fields: object) -> Any:
        assert "private-" not in repr(fields)
        if operation == "frequency":
            assert fields == {"active": [False, False, True]}
            assert all(type(item) is bool for item in fields["active"])
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", verify)
    stream = io.StringIO()
    console = Console(file=stream, width=160, force_terminal=False)
    render.emit(
        console,
        {
            "name": "private-name",
            "labels": ["private-first", "private-next"],
            "tail": 123456789012345678901234567890,
            "series": [{"data": "private-hidden"}],
        },
        view="GET /analytics/overview",
        as_json=False,
    )
    render.emit(
        console,
        {
            "items": [
                {"count": False},
                {"total": -1},
                {"scan_count": 10**400, "date": "private-date"},
            ]
        },
        view="GET /analytics/scan-frequency",
        as_json=False,
    )
    render.emit(
        console,
        {
            "items": [
                {
                    "id": "private-id",
                    "has_password": True,
                    "password": "private-raw",
                    "mfa_method": "magic_link",
                    "mfa_email": "private-address",
                }
            ],
            "auth_checks": [
                {"test_user_id": "private-id", "status": "private-result"},
                {"test_user_id": "private-id", "status": "private-older"},
            ],
        },
        view="GET /domains/{domainId}/test-users",
        as_json=False,
    )
    render.emit(
        console,
        {
            "credentials": [
                {"username": "private-user", "password": "private-raw", "totp": "private-key"}
            ]
        },
        view="GET /chat/{chatId}/credentials",
        as_json=False,
    )
    text = stream.getvalue()
    for expected in (
        "private-name",
        "private-first, private-next",
        "123456789012345678901234567890",
        "private-address",
        "private-result",
        "private-user",
    ):
        assert expected in text
    for hidden in ("private-hidden", "private-raw", "private-key", "private-older"):
        assert hidden not in text


def test_report_projection_excludes_unrelated_values(monkeypatch: pytest.MonkeyPatch) -> None:
    native = render.local_policy

    def verify(operation: str, **fields: object) -> Any:
        assert "sensitive-" not in repr(fields)
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", verify)
    stream = io.StringIO()
    console = Console(file=stream, width=160, force_terminal=False)
    render.emit(
        console,
        {
            "steps": [
                {"args": {"sensitive-key": "sensitive-body"}, "event_id": "event"},
                {"result": "sensitive-output"},
                {"finding": {"title": "Public title", "description": "sensitive-detail"}},
            ]
        },
        view="GET /scans/{scanId}/trace",
        as_json=False,
    )
    render.emit(
        console,
        {
            "items": [
                {"pr_title": "Review", "findings": {"total": 3, "evidence": "sensitive-proof"}}
            ],
            "counts": {"open": 2, "note": "sensitive-text"},
        },
        view="GET /pr-reviews",
        as_json=False,
    )
    render.emit(
        console,
        {"chat": {"sandbox_api_url": "sensitive-url"}},
        view="GET /chat/{chatId}",
        as_json=False,
    )
    text = stream.getvalue()
    for expected in (
        "arguments: 1 field(s)",
        "result: text (16 character(s))",
        "Public title",
        "Review",
        "sandbox attached",
    ):
        assert expected in text
    assert "sensitive-" not in text


def test_large_trace_summary_keeps_the_body_out_of_display_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native = render.local_policy
    sizes: list[int] = []

    def measure(operation: str, **fields: object) -> Any:
        payload = json.dumps(fields)
        assert "private-data" not in payload
        sizes.append(len(payload.encode()))
        return native(operation, **fields)

    monkeypatch.setattr(render, "local_policy", measure)
    size = 4 * 1024 * 1024
    stream = io.StringIO()
    render.emit(
        Console(file=stream, width=160, force_terminal=False),
        {"steps": [{"result": "private-data".ljust(size, "x"), "event_id": "one"}]},
        as_json=False,
        view="GET /scans/{scanId}/trace",
    )
    assert f"result: text ({size} character(s))" in stream.getvalue()
    assert 0 < sum(sizes) < 4096


def test_account_display_keeps_secrets_and_local_labels_out_of_the_pipe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native = terminal_text.local_policy

    def check(operation: str, **fields: Any) -> Any:
        assert "private" not in repr(fields)
        return native(operation, **fields)

    monkeypatch.setattr(terminal_text, "local_policy", check)
    stream = io.StringIO()
    console = Console(file=stream, width=180, force_terminal=False)
    record = {
        "api_token": "private-token",
        "device_name": "[bold]private-device[/]\x1b[2J",
        "scope_profile": "private_profile\x07",
        "scopes": ["private-grant\x1b", {"token": "private-nested"}],
        "scope_ceiling": ["private-ceiling\n"],
        "organization_id": "private-org",
        "organization_name": "[link=private]name[/link]",
    }
    terminal_text.print_account(console, "whoami", {**record, "expires_at": 1800000000})
    terminal_text.print_account(console, "session", record, show=True)
    terminal_text.print_account(console, "workspace", record, external=True)
    terminal_text.print_account(console, "updated", record, show=True)
    text = stream.getvalue()
    assert "[bold]private-device[/]\\x1b[2J" in text
    assert "Token expires: 1800000000" in text
    assert "[link=private]name[/link]" in text
    assert "Private Profile\\x07 · 1 scope granted" in text
    assert "private-grant\\x1b" in text and "private-ceiling\\x0a" in text
    assert "private-token" not in text and "private-nested" not in text
    assert "\x07" not in text and "\x1b" not in text
