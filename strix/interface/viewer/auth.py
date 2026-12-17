"""Viewer email verification state and the relay client.

The local viewer proxies email verification and encrypted-report delivery to
the Strix relay (``STRIX_APP_URL``). The browser never talks to the relay
directly, and the report password generated locally is never sent to it.

State lives in ``~/.strix/viewer-auth.json`` (0600). ``is_verified`` is a local
flag that unlocks browsing the run history list; the relay still enforces token
expiry when a report is actually sent.
"""

from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from strix.interface.viewer.native import viewer_relay
from strix.utils.secret_files import write_secret_text


AUTH_PATH = Path.home() / ".strix" / "viewer-auth.json"


class RelayError(Exception):
    """A relay call failed. ``code`` is a stable, machine-readable reason."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


# --- local state ------------------------------------------------------------


def read_auth() -> dict[str, Any] | None:
    """Return the stored ``{email, token, verified_at}`` record, or None."""
    try:
        data = json.loads(AUTH_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    email = data.get("email")
    token = data.get("token")
    if not isinstance(email, str) or not email or not isinstance(token, str) or not token:
        return None
    return data


def parse_expiry(raw: object) -> datetime | None:
    """Parse a relay ``expires_at`` value into an aware UTC datetime.

    Accepts both ISO 8601 strings and epoch seconds (as a number or numeric
    string) so a valid relay expiry is not misread as missing. Returns None only
    when it is genuinely absent or unparseable; both the local gate (see
    ``is_verified``) and OTP verification (see ``otp_verify``) fail closed on such
    values, matching the relay, which rejects a token with no valid expiry.
    """
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int | float):
        return _from_epoch(raw)
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return _from_epoch(float(raw))
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _expiry(record: dict[str, Any]) -> datetime | None:
    """The stored ``verified_at`` parsed to a datetime, or None if unusable."""
    return parse_expiry(record.get("verified_at"))


def _from_epoch(seconds: float) -> datetime | None:
    """Epoch seconds → aware UTC datetime, or None if out of range."""
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def is_verified() -> bool:
    """True when a usable email + token record with a valid future expiry exists.

    The expiry returned by OTP verification is enforced here so history stops
    unlocking once the token lapses. It fails closed: a record whose expiry is
    absent, blank, or unparseable requires re-verification rather than unlocking
    forever, keeping the local gate in step with the relay (which rejects an
    expired token on report send).
    """
    record = read_auth()
    if record is None:
        return False
    expiry = _expiry(record)
    return expiry is not None and expiry > datetime.now(UTC)


def write_auth(email: str, token: str, verified_at: str) -> None:
    """Atomically persist the auth record with 0600 permissions."""
    payload = json.dumps({"email": email, "token": token, "verified_at": verified_at})
    write_secret_text(AUTH_PATH, payload)


def forget() -> None:
    """Delete the stored auth record. No-op if it is absent."""
    with contextlib.suppress(OSError):
        AUTH_PATH.unlink()


# --- relay client -----------------------------------------------------------


def relay_url() -> str:
    """Read the configured base only when making a relay request."""
    from strix.config.loader import load_settings  # noqa: PLC0415

    return load_settings().viewer.app_url.rstrip("/")


def otp_start(email: str) -> None:
    viewer_relay(kind="start", email=email)


def otp_verify(email: str, code: str) -> dict[str, Any]:
    record = viewer_relay(kind="verify", email=email, code=code).get("record")
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("token"), str)
        or not record["token"]
        or parse_expiry(record.get("expires_at")) is None
    ):
        raise RelayError("unavailable")
    return record


def feedback_submit(email: str, message: str) -> None:
    viewer_relay(kind="feedback", email=email, message=message)


__all__ = [
    "AUTH_PATH",
    "RelayError",
    "feedback_submit",
    "forget",
    "is_verified",
    "otp_start",
    "otp_verify",
    "read_auth",
    "relay_url",
    "write_auth",
]
