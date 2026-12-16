"""Fail closed before a reporting request when strict TLS is unavailable."""

from __future__ import annotations

import ssl
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from strix.interface import report_tls
from strix.interface.tickets import _submit
from strix.interface.viewer import auth


@pytest.mark.parametrize("mode", ["1", "true", ""])
def test_strict_reporting_never_retries_with_platform_tls(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.setenv("STRIX_REQUIRE_PQC", mode)
    monkeypatch.setenv("GITHUB_TOKEN", "fixture")
    monkeypatch.setattr(auth, "_app_url", lambda: "https://example.invalid")
    send = Mock(side_effect=AssertionError("unexpected HTTP request"))
    monkeypatch.setattr(requests.Session, "send", send)
    monkeypatch.setattr(ssl, "SSLContext", lambda _: Mock(spec=["minimum_version"]))
    with pytest.raises(report_tls.ReportTLSError):
        _submit("github", "https://api.github.com/repos/example/demo/issues", {})
    with pytest.raises(auth.RelayError) as caught:
        auth.otp_start("fixture@example.invalid")
    assert caught.value.code == "strict_tls_unavailable"
    send.assert_not_called()


def test_strict_mode_configures_only_hybrid_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    ctx = Mock()
    monkeypatch.setattr(ssl, "SSLContext", lambda _: ctx)
    with pytest.raises(report_tls.ReportTLSError):
        report_tls.post_report("http://example.invalid")

    def post(session: requests.Session, url: str, **kwargs: Any) -> requests.Response:
        assert kwargs["allow_redirects"] is False
        adapter = session.get_adapter(url)
        assert isinstance(adapter, report_tls._HybridAdapter)
        request = requests.Request("POST", url).prepare()
        _, options = adapter.build_connection_pool_key_attributes(request, verify=True)
        assert options["ssl_context"] is ctx
        return requests.Response()

    monkeypatch.setattr(requests.Session, "post", post)
    report_tls.post_report("https://example.invalid")
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    ctx.set_groups.assert_called_once_with("X25519MLKEM768")
