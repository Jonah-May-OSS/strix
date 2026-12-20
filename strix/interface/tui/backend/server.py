"""Private framed IPC connection used by the Go TUI."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any

from strix.interface.tui.backend import _DisplayFrames
from strix.interface.tui.backend.protocol import (
    MAX_COLLECTION_FRAME_BYTES,  # noqa: F401 - native frame limit
    MAX_COMMAND_BYTES,
    decode_message,
    envelope,  # noqa: F401 - native response envelope
    frame,
)


if TYPE_CHECKING:
    from strix.interface.tui.backend.controller import TuiController

logger = logging.getLogger(__name__)

_HANDSHAKE_TIMEOUT = 10.0
_COLLECTIONS = ("agents", "events", "vulnerabilities")


class _MessageTooLargeError(ValueError):
    pass


class TuiBackendServer(_DisplayFrames):
    """Serve one TUI child over an authenticated, connected socket."""

    def __init__(self, controller: TuiController) -> None:
        self._init_frames(controller)

    async def _read_loop(self) -> None:
        try:
            while True:
                raw = await self._read_frame(MAX_COMMAND_BYTES)
                response, resync = await self._handle_message(raw)
                if response is not None:
                    await self._send_command_response(response)
                if resync is not None:
                    await self._resync_collection(resync)
        except asyncio.CancelledError:
            raise
        except (EOFError, ConnectionError, OSError):
            self._close_socket()

    _decode_message = staticmethod(decode_message)

    async def _handle_message(self, raw: bytes) -> tuple[dict[str, Any] | None, str | None]:
        request_id: str | None = None
        command = ""
        try:
            request_id, command, payload = self._decode_message(raw)
            self._remember_request(request_id)
            if command == "collection.resync":
                return self._resync_response(request_id, payload)
            result = await self.controller.handle(command, payload)
            return self._command_result(request_id, command, result), None
        except Exception as exc:  # noqa: BLE001 - command failures are protocol results
            return self._command_failure(raw, request_id, command, exc), None

    async def _send(self, message: dict[str, Any]) -> None:
        await self._send_raw(self._encode(message))

    async def _send_raw(self, raw: bytes) -> None:
        connection = self._connected_socket()
        framed = frame(raw)
        async with self._write_lock:
            await asyncio.get_running_loop().sock_sendall(connection, framed)

    async def _flush_updates(self) -> None:
        async with self._sync_lock:
            await self._send_state_if_changed()
            for name in _COLLECTIONS:
                await self._send_collection_if_changed(name)

    async def _resync_collection(self, name: str) -> None:
        async with self._sync_lock:
            await self._send_collection_if_changed(name, resync=True)
