"""Host integration with the private Rust viewer authentication worker."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from strix.interface.viewer import native


if TYPE_CHECKING:
    from pathlib import Path


def test_legacy_status_restart_and_forget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "viewer-auth.json"
    monkeypatch.setattr(native, "AUTH_PATH", path)
    row = {
        "email": "user@example.invalid",
        "token": "private",
        "verified_at": "2099-01-01T00:00:00Z",
    }
    path.write_text(json.dumps(row), encoding="utf-8")
    assert native.auth_status() == {"email": row["email"], "verified": True}
    native._auth_pipe.close()
    assert native.is_verified()
    path.write_text(json.dumps({**row, "verified_at": 0}), encoding="utf-8")
    assert not native.is_verified()
    native.forget()
    assert not path.exists()
    assert native.auth_status() == {"verified": False, "email": None}


def test_missing_worker_does_not_unlock_history(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REPORT_BIN", "not-installed")
    assert not native.is_verified()
    with pytest.raises(native.RelayError):
        native.forget()


def test_otp_handoff_only_returns_email(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "viewer-auth.json"
    monkeypatch.setattr(native, "AUTH_PATH", path)
    relay = Mock(return_value={"ok": True, "email": "user@example.invalid", "token": "private"})
    monkeypatch.setattr(native, "_relay", relay)
    action = {"kind": "verify", "email": "user@example.invalid", "code": "fixture"}
    assert native.viewer_relay(**action) == {"verified": True, "email": "user@example.invalid"}
    relay.assert_called_once_with(["viewer-relay"], {"action": {**action, "auth_path": str(path)}})
    relay.return_value = {"ok": True}
    with pytest.raises(native.RelayError):
        native.viewer_relay(**action)
