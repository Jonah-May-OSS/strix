"""Loopback bridge for wallet clients that only accept secrets in argv.

The ``mppx`` CLI accepts custom HTTP headers through ``-H`` only.  Passing a
Strix API token that way exposes it to process-listing tools.  This module keeps
the token in the Strix process and injects it while forwarding the wallet's few
requests (challenge probes and the paid retry) to the fixed billing endpoint.
"""

from __future__ import annotations

import base64
import json
import subprocess
import threading
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import requests

from strix.interface.viewer import native


if TYPE_CHECKING:
    from collections.abc import Callable, Generator


_DEFAULT_REQUEST_TIMEOUT_S = 120.0
_MAX_UPSTREAM_RESPONSE_BYTES = 1024 * 1024


class _ResponseTooLargeError(Exception):
    """The fixed billing endpoint returned more data than a wallet needs."""


@dataclass(frozen=True)
class WalletUpstreamResponse:
    """A bounded upstream response observed by the trusted loopback bridge."""

    status_code: int
    body: bytes


def _bounded_response_body(response: requests.Response) -> bytes:
    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            if int(content_length) > _MAX_UPSTREAM_RESPONSE_BYTES:
                raise _ResponseTooLargeError
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_content(chunk_size=64 * 1024):
        if not chunk:
            continue
        total += len(chunk)
        if total > _MAX_UPSTREAM_RESPONSE_BYTES:
            raise _ResponseTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def _error(message: str) -> dict[str, Any]:
    return {
        "status": 502,
        "headers": [("Content-Type", "application/json")],
        "body": base64.b64encode(json.dumps({"error": message}).encode()).decode(),
    }


@dataclass(frozen=True, repr=False)
class _BillingHost:
    url: str
    api_token: str
    workspace_id: str | None
    body: bytes
    timeout: float
    observer: Callable[[WalletUpstreamResponse], None] | None

    def submit(self, headers: dict[str, str]) -> dict[str, Any]:
        # Only the host has the API token. Never trust a client-provided URL or body.
        headers["X-Strix-Authorization"] = f"Bearer {self.api_token}"
        if self.workspace_id:
            headers["X-Strix-Workspace"] = self.workspace_id
        try:
            response = requests.request(
                "POST",
                self.url,
                headers=headers,
                data=self.body,
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,
            )
            try:
                data = _bounded_response_body(response)
                status = response.status_code
                fields = list(response.headers.items())
            finally:
                response.close()
        except _ResponseTooLargeError:
            return _error("Strix billing response was too large")
        except requests.RequestException:
            return _error("Could not reach the Strix billing endpoint")
        if self.observer is not None:
            with suppress(Exception):
                self.observer(WalletUpstreamResponse(status, data))
        return {"status": status, "headers": fields, "body": base64.b64encode(data).decode()}

    def serve(self, child: subprocess.Popen[bytes], stopped: threading.Event) -> None:
        assert child.stdin is not None and child.stdout is not None
        try:
            for line in child.stdout:
                if stopped.is_set():
                    return
                result = self.submit(dict(json.loads(line)))
                if stopped.is_set():
                    return
                child.stdin.write(json.dumps(result).encode() + b"\n")
                child.stdin.flush()
        except (OSError, ValueError):
            return
        finally:
            # Never replay a request after losing the result of a payment.
            if child.poll() is None:
                with suppress(OSError):
                    child.kill()


@contextmanager
def wallet_payment_bridge(
    *,
    upstream_url: str,
    api_token: str,
    workspace_id: str | None = None,
    expected_body: bytes,
    timeout: float | None = None,
    response_observer: Callable[[WalletUpstreamResponse], None] | None = None,
) -> Generator[str]:
    """Yield a one-run loopback URL that injects the Strix API token upstream.

    The random path prevents accidental cross-process requests and limits local
    denial-of-service races.  It is not an authentication boundary against a
    same-user process that can inspect another process's argv.
    """
    binary = native.executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install the matching strix-report for the wallet bridge")
    host = _BillingHost(
        upstream_url,
        api_token,
        workspace_id,
        expected_body,
        timeout or _DEFAULT_REQUEST_TIMEOUT_S,
        response_observer,
    )
    with subprocess.Popen(  # noqa: S603 - trusted reporter with a private pipe
        [str(binary), "wallet-bridge"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=native._environment(),
    ) as child:
        assert child.stdin is not None and child.stdout is not None
        stopped = threading.Event()
        thread = threading.Thread(
            target=host.serve, args=(child, stopped), name="strix-wallet-host", daemon=True
        )
        try:
            deadline = native._Deadline(child)
            deadline.arm(10)
            try:
                child.stdin.write(base64.b64encode(expected_body) + b"\n")
                child.stdin.flush()
                url = child.stdout.readline().decode("ascii").strip()
            finally:
                deadline.close()
            if not url.startswith("http://127.0.0.1:"):
                raise OSError("Wallet bridge failed to bind loopback")
            thread.start()
            yield url
        finally:
            stopped.set()
            if child.poll() is None:
                with suppress(OSError):
                    child.kill()
            if thread.is_alive():
                thread.join(timeout=1)
