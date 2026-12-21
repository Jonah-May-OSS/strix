"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import inspect
import io
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.manifest import Environment, Manifest

from strix import storage
from strix.config import load_settings
from strix.runtime import status
from strix.runtime.backends import backend_supports_bind_mounts, get_backend
from strix.runtime.caido_bootstrap import bootstrap_caido, start_proxy_fallback
from strix.runtime.caido_handle import CaidoBootstrapHandle
from strix.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.sandbox.entries import BaseEntry
    from agents.sandbox.session import BaseSandboxSession

    from strix.runtime.status import StatusSink


logger = logging.getLogger(__name__)


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080
_DISABLE_PROXY_ENV = "STRIX_DISABLE_PROXY"


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"


# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".strix-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120

_host_identity_env = storage.host_identity_env


def _proxy_env(caido_url: str, *, enabled: bool) -> dict[str, str]:
    if not enabled:
        return {_DISABLE_PROXY_ENV: "1"}
    return {
        "http_proxy": caido_url,
        "https_proxy": caido_url,
        "ALL_PROXY": caido_url,
        "NO_PROXY": "localhost,127.0.0.1",
    }


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return storage.source_mounts(local_sources, _WORKSPACE_ROOT)


build_manifest_entries = storage.build_manifest_entries
build_extra_file_archive = storage.build_extra_file_archive


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


async def _bootstrap_or_fall_back(
    session: Any, *, host_url: str, container_url: str, upstream: str | None
) -> Any:
    try:
        return await bootstrap_caido(session, host_url=host_url, container_url=container_url)
    except Exception:
        await _start_pass_through(session, upstream)
        raise


async def _start_pass_through(session: Any, upstream: str | None) -> None:
    try:
        started = await start_proxy_fallback(session, port=_CONTAINER_CAIDO_PORT, upstream=upstream)
    except Exception:
        logger.exception("Pass-through proxy raised after the Caido bootstrap failed")
        return
    if started:
        logger.warning("Caido bootstrap failed; sandbox traffic now uses a pass-through proxy")
    else:
        logger.error("Caido bootstrap failed and the pass-through proxy did not start")


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    proxy: bool = True,
    proxy_upstream: str | None = None,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.

    ``proxy=False`` brings the sandbox up without the Caido proxy: nothing is
    routed through it and the bundle's ``caido_client`` is ``None``.

    When the Caido bootstrap fails, a pass-through proxy takes over Caido's port
    so the sandbox keeps its network. ``proxy_upstream`` (``host:port``) names
    the proxy Caido forwards to inside the sandbox, if any; the pass-through
    then relays only to it.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    backend_name = load_settings().runtime.backend
    backend = get_backend(backend_name)

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = build_bind_mounts(local_sources)
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # agent-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "HOST_GATEWAY": "host.docker.internal",
                **_host_identity_env(),
                **_proxy_env(container_caido_url, enabled=proxy),
            },
        ),
    )
    exposed_ports = (_CONTAINER_CAIDO_PORT,) if proxy else ()

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s)",
        scan_id,
        backend_name,
        image,
    )

    async def _bring_up() -> tuple[Any, Any]:
        report("Starting sandbox container")
        client, session = await _create_or_discard(
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=exposed_ports,
                bind_mounts=bind_mounts,
            )
        )
        try:
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
        scheme = "https" if caido_endpoint.tls else "http"
        host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        return host_caido_url

    def _caido(session: Any, host_caido_url: str) -> Any:
        return _bootstrap_or_fall_back(
            session,
            host_url=host_caido_url,
            container_url=container_caido_url,
            upstream=proxy_upstream,
        )

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=exposed_ports,
        )

        async def _caido_when_up() -> Any:
            session = await deferred.resolve()
            return await _caido(session, await _caido_url(session))

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "caido_client": CaidoBootstrapHandle(
                asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
            )
            if proxy
            else None,
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    bundle = {
        "client": client,
        "session": session,
        "caido_client": CaidoBootstrapHandle(
            asyncio.create_task(
                _caido(session, await _caido_url(session)), name=f"caido-bootstrap-{scan_id}"
            )
        )
        if proxy
        else None,
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        status.schedule_discard(pending)
        raise


_discard_when_created = status.discard_when_created
_discard_session = status.discard_session
cleanup = status.cleanup
