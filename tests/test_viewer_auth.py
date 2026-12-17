"""Tests for viewer auth state and the relay client mapping."""

from __future__ import annotations

import stat
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from strix.interface.viewer import auth


def _iso(delta: timedelta) -> str:
    return (datetime.now(UTC) + delta).isoformat()


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _tmp_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    monkeypatch.setattr(auth, "AUTH_PATH", home / ".strix" / "viewer-auth.json")
    return auth.AUTH_PATH


def test_write_read_forget_roundtrip() -> None:
    assert auth.read_auth() is None
    assert auth.is_verified() is False

    auth.write_auth(email="user@example.com", token="tok-123", verified_at=_iso(timedelta(days=30)))  # nosec B106

    record = auth.read_auth()
    assert record is not None
    assert record["email"] == "user@example.com"
    assert record["token"] == "tok-123"
    assert auth.is_verified() is True

    auth.forget()
    assert auth.read_auth() is None
    assert auth.is_verified() is False
    # Forget is a no-op when the file is already gone.
    auth.forget()


def test_is_verified_enforces_expiry() -> None:
    # An expired record still reads back, but no longer unlocks history.
    auth.write_auth(email="a@b.com", token="t", verified_at=_iso(timedelta(hours=-1)))  # nosec B106
    assert auth.read_auth() is not None
    assert auth.is_verified() is False

    # A future expiry unlocks it.
    auth.write_auth(email="a@b.com", token="t", verified_at=_iso(timedelta(hours=1)))  # nosec B106
    assert auth.is_verified() is True


def test_is_verified_fails_closed_when_expiry_absent_or_unparseable() -> None:
    # No/blank expiry: fail closed rather than unlocking history forever.
    auth.write_auth(email="a@b.com", token="t", verified_at="")  # nosec B106
    assert auth.read_auth() is not None
    assert auth.is_verified() is False

    # Garbage expiry likewise requires re-verification.
    auth.write_auth(email="a@b.com", token="t", verified_at="not-a-date")  # nosec B106
    assert auth.is_verified() is False


def test_is_verified_accepts_epoch_expiry() -> None:
    # A relay expiry expressed as epoch seconds must not be misread as missing.
    future = (datetime.now(UTC) + timedelta(hours=1)).timestamp()
    past = (datetime.now(UTC) - timedelta(hours=1)).timestamp()

    # As a numeric string (how write_auth persists it).
    auth.write_auth(email="a@b.com", token="t", verified_at=str(future))  # nosec B106
    assert auth.is_verified() is True
    auth.write_auth(email="a@b.com", token="t", verified_at=str(past))  # nosec B106
    assert auth.is_verified() is False

    # As a raw JSON number, if a record is written that way.
    auth.AUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
    auth.AUTH_PATH.write_text(
        f'{{"email": "a@b.com", "token": "t", "verified_at": {future}}}', encoding="utf-8"
    )
    assert auth.is_verified() is True


def test_write_auth_is_0600() -> None:
    auth.write_auth(email="a@b.com", token="t", verified_at="")  # nosec B106
    mode = stat.S_IMODE(auth.AUTH_PATH.stat().st_mode)
    assert mode == 0o600


def test_read_auth_rejects_incomplete_record() -> None:
    auth.AUTH_PATH.parent.mkdir(parents=True, exist_ok=True)
    auth.AUTH_PATH.write_text('{"email": "a@b.com"}', encoding="utf-8")
    assert auth.read_auth() is None
    assert auth.is_verified() is False


def test_otp_verify_requires_a_token_and_usable_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    expires = _iso(timedelta(hours=1))
    record = {"token": "t", "email": "a@b.com", "expires_at": expires}
    relay = Mock(return_value={"ok": True, "record": record})
    monkeypatch.setattr(auth, "viewer_relay", relay)
    assert auth.otp_verify("a@b.com", "123456") == record
    relay.assert_called_once_with(kind="verify", email="a@b.com", code="123456")
    for invalid in [
        None,
        {},
        {**record, "token": ""},
        *[{**record, "expires_at": value} for value in (None, "", "later")],
    ]:
        relay.return_value = {"ok": True, "record": invalid}
        with pytest.raises(auth.RelayError) as exc:
            auth.otp_verify("a@b.com", "123456")
        assert exc.value.code == "unavailable"
