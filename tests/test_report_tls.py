"""The viewer uses private pipes and never retries relay calls with platform TLS."""

import json
import subprocess
import sys
from unittest.mock import Mock

import pytest

from strix.interface.viewer import native


@pytest.fixture
def bridge(monkeypatch: pytest.MonkeyPatch) -> Mock:
    monkeypatch.setenv("STRIX_REPORT_BIN", sys.executable)
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    monkeypatch.setattr(native, "relay_url", lambda: "https://example.invalid")
    send = Mock(return_value=b'{"ok":true}')
    monkeypatch.setattr(native, "run_native", send)
    return send


@pytest.mark.parametrize("mode", ["true", "", "2"])
def test_invalid_policy_never_sends(
    monkeypatch: pytest.MonkeyPatch, mode: str, bridge: Mock
) -> None:
    monkeypatch.setenv("STRIX_REQUIRE_PQC", mode)
    with pytest.raises(native.RelayError) as caught:
        native.viewer_relay(kind="start", email="fixture@example.invalid")
    assert caught.value.code == "strict_tls_unavailable"
    bridge.assert_not_called()


def test_relay_policy_and_private_input(monkeypatch: pytest.MonkeyPatch, bridge: Mock) -> None:
    native.viewer_relay(kind="feedback", email="fixture@example.invalid", message="sample")
    bridge.assert_called_once()
    args, data = bridge.call_args.args
    assert args == [sys.executable, "viewer-relay"]
    assert json.loads(data) == {
        "strict": True,
        "app_url": "https://example.invalid",
        "action": {"kind": "feedback", "email": "fixture@example.invalid", "message": "sample"},
    }
    monkeypatch.setattr(native, "relay_url", lambda: "http://example.invalid")
    with pytest.raises(native.RelayError) as caught:
        native.viewer_relay(kind="start", email="fixture@example.invalid")
    assert caught.value.code == "strict_tls_unavailable"
    bridge.assert_called_once()


def test_no_retry_or_downgrade(bridge: Mock) -> None:
    bridge.side_effect = subprocess.TimeoutExpired("viewer-relay", 15)
    with pytest.raises(native.RelayError) as caught:
        native.viewer_relay(kind="start", email="fixture@example.invalid")
    assert caught.value.code == "unavailable"
    bridge.assert_called_once()


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (b'{"error":"invalid_code"}', "invalid_code"),
        (b"[]", "unavailable"),
        (b"malformed", "unavailable"),
        (b"{}", "unavailable"),
    ],
)
def test_relay_errors(bridge: Mock, body: bytes, error: str) -> None:
    bridge.return_value = body
    with pytest.raises(native.RelayError) as caught:
        native.viewer_relay(kind="verify", email="fixture@example.invalid", code="sample")
    assert caught.value.code == error
    bridge.assert_called_once()
