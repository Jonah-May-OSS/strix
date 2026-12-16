"""TLS policy shared by the Python report relay and ticket submitter."""

from __future__ import annotations

import os
import ssl
from typing import TYPE_CHECKING, Any

import requests


if TYPE_CHECKING:
    from requests.adapters import _HostParams, _PoolKwargs


class ReportTLSError(ValueError):
    """Strict transport is unavailable. No request has been sent."""


class _HybridAdapter(requests.adapters.HTTPAdapter):
    def __init__(self, context: ssl.SSLContext) -> None:
        self.context = context
        super().__init__()

    def build_connection_pool_key_attributes(
        self, request: requests.PreparedRequest, verify: Any, cert: Any = None
    ) -> tuple[_HostParams, _PoolKwargs]:
        host, options = super().build_connection_pool_key_attributes(request, verify, cert)
        # Requests applies these options to direct and proxied connection pools.
        options["ssl_context"] = self.context
        return host, options


def _strict_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    configure = getattr(context, "set_groups", None)
    if configure is None or not hasattr(
        requests.adapters.HTTPAdapter, "build_connection_pool_key_attributes"
    ):
        raise ReportTLSError(
            "Strict reporting TLS needs Python 3.15+, a compatible OpenSSL and Requests. "
            "Use strix-report for native ticket submission."
        )
    try:
        configure("X25519MLKEM768")
    except (ValueError, ssl.SSLError) as exc:
        raise ReportTLSError("OpenSSL cannot enforce X25519MLKEM768.") from exc
    return context


def post_report(
    url: str, *, timeout: int | tuple[int, int] = 30, **kwargs: Any
) -> requests.Response:
    """Preserve the platform TLS policy unless strict hybrid exchange is required."""
    mode = os.environ.get("STRIX_REQUIRE_PQC", "0")
    if mode == "0":
        return requests.post(url, timeout=timeout, **kwargs)
    if mode != "1":
        raise ReportTLSError("STRIX_REQUIRE_PQC must be 0 or 1.")
    if not url.lower().startswith("https://"):
        raise ReportTLSError("Strict reporting TLS requires an HTTPS endpoint.")
    with requests.Session() as session:
        session.mount("https://", _HybridAdapter(_strict_context()))
        # No redirect may move the request to a different transport or destination.
        kwargs["allow_redirects"] = False
        return session.post(url, timeout=timeout, **kwargs)
