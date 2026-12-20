from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

from agents.sandbox.session.manager import Instrumentation  # noqa: F401 - native pending state
from agents.sandbox.session.sandbox_session import SandboxSession
from agents.sandbox.session.sandbox_session_state import SandboxSessionState
from agents.sandbox.snapshot import NoopSnapshot  # noqa: F401 - native pending state

from strix.runtime.status import DeferredResources, DeferredSandboxClient


__all__ = ["DeferredSandboxClient", "DeferredSandboxSession"]


if TYPE_CHECKING:
    import io
    from collections.abc import Sequence
    from pathlib import Path

    from agents.sandbox.entries import BaseEntry
    from agents.sandbox.manifest import Manifest
    from agents.sandbox.materialization import MaterializedFile
    from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
    from agents.sandbox.types import ExecResult, ExposedPortEndpoint, User


logger = logging.getLogger(__name__)


class _PendingSessionState(SandboxSessionState):
    type: str = "pending"


class DeferredSandboxSession(DeferredResources, SandboxSession):
    def __init__(
        self,
        bring_up: asyncio.Task[tuple[Any, BaseSandboxSession]],
        *,
        manifest: Manifest,
        exposed_ports: tuple[int, ...] = (),
    ) -> None:
        self._init_pending(bring_up, manifest, exposed_ports)

    async def resolve(self) -> BaseSandboxSession:
        if self._resolved is not None:
            return self._resolved
        client, session = await asyncio.shield(self._bring_up)
        self._adopt(client, session)
        return session

    async def start(self) -> None:
        if self._resolved is None:
            return
        await self._resolved.start()

    async def _validate_manifest_application(self, *, only_ephemeral: bool = False) -> None:
        session = await self.resolve()
        await session._validate_manifest_application(only_ephemeral=only_ephemeral)

    async def apply_manifest(self, *, only_ephemeral: bool = False) -> Any:
        session = await self.resolve()
        return await session.apply_manifest(only_ephemeral=only_ephemeral)

    async def _apply_entry_batch(
        self,
        entries: Sequence[tuple[Path, BaseEntry]],
        *,
        base_dir: Path,
    ) -> list[MaterializedFile]:
        del base_dir
        session = await self.resolve()
        return await session._apply_entry_batch(entries, base_dir=session._manifest_base_dir())

    async def exec(self, *command: str | Path, **kwargs: Any) -> ExecResult:
        await self.resolve()
        return await super().exec(*command, **kwargs)

    async def ls(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().ls(*args, **kwargs)

    async def rm(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().rm(*args, **kwargs)

    async def mkdir(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().mkdir(*args, **kwargs)

    async def read(self, path: Path, *, user: str | User | None = None) -> io.IOBase:
        await self.resolve()
        return await super().read(path, user=user)

    async def write(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().write(*args, **kwargs)

    async def resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        await self.resolve()
        return await super().resolve_exposed_port(port)

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        session = await self.resolve()
        return await session._resolve_exposed_port(port)

    async def pty_exec_start(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().pty_exec_start(*args, **kwargs)

    async def pty_write_stdin(self, *args: Any, **kwargs: Any) -> Any:
        await self.resolve()
        return await super().pty_write_stdin(*args, **kwargs)

    async def pty_terminate_all(self) -> None:
        if self._resolved is None:
            return
        await super().pty_terminate_all()

    async def persist_workspace(self) -> io.IOBase:
        await self.resolve()
        return await super().persist_workspace()

    async def hydrate_workspace(self, data: io.IOBase) -> None:
        await self.resolve()
        await super().hydrate_workspace(data)
