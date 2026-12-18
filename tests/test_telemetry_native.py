"""Exercise the isolated host adapter without contacting either service."""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from strix.interface.viewer import session
from strix.telemetry import _common, events, posthog, scarf


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    recorded: list[dict[str, Any]] = []

    def send(command: list[str], payload: bytes, *, timeout: float) -> bytes:
        recorded.append({"command": command, "data": json.loads(payload), "timeout": timeout})
        return b"true\n"

    monkeypatch.setattr(events, "run_native", send)
    monkeypatch.setattr(
        "strix.config.load_settings",
        lambda: SimpleNamespace(telemetry=SimpleNamespace(enabled=True)),
    )
    monkeypatch.setattr(events, "executable", lambda *_: Path("fake"))
    monkeypatch.setattr(events, "is_first_run", lambda: True)
    for key in ("HTTPS_PROXY", "ALL_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(key, raising=False)
        monkeypatch.delenv(key.lower(), raising=False)
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    monkeypatch.setenv("STRIX_TELEMETRY", "1")
    return recorded


@pytest.mark.parametrize(
    ("key", "value"),
    [("STRIX_TELEMETRY", "0"), ("STRIX_REQUIRE_PQC", "wrong"), ("HTTPS_PROXY", "http://local")],
)
def test_skip_before_first_run_marker(
    calls: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, key: str, value: str
) -> None:
    monkeypatch.setenv(key, value)
    monkeypatch.setattr(events, "is_first_run", lambda: pytest.fail("must not touch .seen"))
    posthog.start(None, None, is_whitebox=False, interactive=False, has_instructions=False)
    assert not calls


def test_config_opt_out(calls: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "strix.config.load_settings",
        lambda: SimpleNamespace(telemetry=SimpleNamespace(enabled=False)),
    )
    scarf.error("startup")
    assert not calls


def test_isolated_native_request(calls: list[dict[str, Any]]) -> None:
    posthog.start(
        "vendor/model", "quick", is_whitebox=True, interactive=False, has_instructions=False
    )
    scarf.error("failure", ValueError("private"))
    assert len(calls) == 2
    assert calls[0]["command"] == ["fake", "analytics-submit"]
    assert calls[0]["timeout"] == 6
    first, last = [r["data"] for r in calls]
    assert first["session"] == last["session"]
    assert first["strict"] and first["enabled"]
    assert first["properties"]["first_run"]
    assert last["destination"] == "scarf"
    assert last["properties"]["exception_type"] == ["builtins", "ValueError"]
    assert "private" not in repr(calls)


def test_end_retries_failure_and_suppresses_duplicate(
    calls: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    state = SimpleNamespace(
        posthog_scan_ended_sent=False,
        scan_ended_exit_reason=None,
        get_process_accounting=lambda: {"usage": {}, "providers": {}, "duration_seconds": 1},
        run_record={},
        vulnerability_reports=[{"title": "private", "severity": "high"}],
    )
    with monkeypatch.context() as patch:
        patch.setattr(events, "executable", lambda *_: None)
        posthog.end(state, "user_exit")
    assert not state.posthog_scan_ended_sent
    posthog.end(state)
    posthog.end(state)
    assert state.posthog_scan_ended_sent
    assert len(calls) == 1
    assert calls[0]["data"]["properties"]["exit_reason"] == "user_exit"
    assert calls[0]["data"]["properties"]["duration_seconds"] == 1
    assert "clock_ns" not in repr(calls)
    assert "private" not in repr(calls)


@pytest.mark.parametrize("enabled", [True, False])
def test_standalone_viewer_passes_only_startup_context(
    calls: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    enabled: bool,
) -> None:
    monkeypatch.setenv("STRIX_TELEMETRY", "1" if enabled else "0")
    output = io.BytesIO(b'{"message":"test","url":"local","open_browser":false,"live":false}\n')
    request = io.BytesIO()
    child = SimpleNamespace(stdout=output, stdin=request, wait=lambda: 0)
    assert session._host(child, []) == 0
    config = json.loads(request.getvalue())
    if enabled:
        assert set(config["analytics"]) == {"enabled", "strict", "session", "properties"}
        assert config["analytics"]["strict"]
        assert set(config["analytics"]["properties"]) == {"os", "arch", "python", "strix_version"}
    else:
        assert config["analytics"] is None
    assert not calls


def test_marker_is_cached_across_destinations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(_common, "_FIRST_RUN_CACHED", None)
    assert _common.is_first_run()
    assert (tmp_path / ".strix" / ".seen").is_file()
    assert _common.is_first_run()
    monkeypatch.setattr(_common, "_FIRST_RUN_CACHED", None)
    assert not _common.is_first_run()
