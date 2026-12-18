"""Tests for the --fail-on headless severity gate."""

from __future__ import annotations

import importlib
import sys
from types import SimpleNamespace
from typing import Any

import pytest


cli_main: Any = importlib.import_module("strix.interface.main")
cli_args: Any = importlib.import_module("strix.interface.cli_args")


def _stub_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cli_main,
        "load_settings",
        lambda: SimpleNamespace(runtime=SimpleNamespace(max_local_copy_mb=1024)),
    )


def test_gate_forwards_only_severities(monkeypatch: pytest.MonkeyPatch) -> None:
    from strix.report import writer  # noqa: PLC0415

    exchange = writer.record_exchange

    def capture(request: bytes, *, timeout: int) -> bytes:
        assert b"private" not in request
        return exchange(request, timeout=timeout)

    monkeypatch.setattr(writer, "record_exchange", capture)
    row = {"severity": "low", "description": "private"}
    assert not cli_main.findings_fail_build([row], "high")
    assert cli_main.findings_fail_build([row, {}], "high")


def test_parse_fail_on_is_case_insensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-t", "https://test.com/", "-n", "--fail-on", "HIGH"]
    )

    args = cli_main.parse_arguments()

    assert args.fail_on == "high"


def test_parse_fail_on_defaults_to_none(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://test.com/", "-n"])

    assert cli_main.parse_arguments().fail_on is None


def test_parse_fail_on_rejects_unknown_severity(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(
        sys, "argv", ["strix", "-t", "https://test.com/", "-n", "--fail-on", "severe"]
    )

    with pytest.raises(SystemExit):
        cli_main.parse_arguments()

    assert "--fail-on" in capsys.readouterr().err


def test_parse_fail_on_requires_non_interactive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(cli_args, "terminal_attached", lambda: True)
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://test.com/", "--fail-on", "high"])

    with pytest.raises(SystemExit):
        cli_main.parse_arguments()

    assert "--fail-on only applies to headless runs" in capsys.readouterr().err


def test_parse_fail_on_without_a_terminal_waits_for_the_headless_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_settings(monkeypatch)
    monkeypatch.setattr(cli_args, "terminal_attached", lambda: False)
    monkeypatch.setattr(sys, "argv", ["strix", "-t", "https://test.com/", "--fail-on", "high"])

    args = cli_main.parse_arguments()

    assert args.fail_on == "high"
    assert args.non_interactive is False
