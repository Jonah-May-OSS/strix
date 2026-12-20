"""UI-independent state and command controller for interactive Strix clients."""

from __future__ import annotations

import asyncio
import webbrowser  # noqa: F401 - native viewer browser callback
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from strix.config import load_settings  # noqa: F401 - native setup validation
from strix.config.settings import DEFAULT_MAX_TURNS  # noqa: F401 - native display defaults
from strix.interface.tui.backend import _ControllerState
from strix.interface.tui.backend.live_view import (
    TuiLiveView,  # noqa: F401 - native display defaults
)
from strix.interface.utils import is_subscription_run  # noqa: F401 - native state projection


ChangeCallback = Callable[[], None]
StartCallback = Callable[[], Awaitable[None]]
VerifyCallback = Callable[[], Awaitable[None]]
QuitCallback = Callable[[], Awaitable[None]]


class TuiController(_ControllerState):
    """Own setup state and expose serializable scan state to any TUI."""

    async def handle(self, command: str, payload: dict[str, Any]) -> dict[str, Any]:
        handlers = {
            "setup.add_target": self._add_target,
            "setup.set_instruction": self._set_instruction,
            "setup.start": self._start,
            "setup.confirm_mount": self._confirm_mount,
            "agent.send_message": self._send_message,
            "approval.decide": self._decide_approval,
            "agent.stop": self._stop_agent,
            "viewer.open": self._open_viewer,
            "app.quit": self._quit,
        }
        handler = handlers.get(command)
        if handler is None:
            raise ValueError(f"Unknown command: {command}")
        result = await handler(payload)
        self.notify_changed()
        return result

    async def _start(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._validate_setup(payload)
        # The model check runs while still on the start screen, for a bare
        # prompt as much as for a named target, so a failure lands in the setup
        # log where the user can fix it and retry rather than in a dead run.
        await self._verify_model()
        if not self.targets:
            # Mounting the working directory needs the user's confirmation, and
            # that is asked in the live view. Enter it now and prepare nothing
            # until the answer arrives, so declining leaves no run behind.
            self._request_mount_consent(str(Path.cwd()))
            return {"started": True}
        await self._begin_scan()
        return {"started": True}

    async def _verify_model(self) -> None:
        if self._on_verify is None:
            return
        with self._setup_activity(verification=True):
            await self._on_verify()

    async def _begin_scan(self) -> None:
        if self._on_start is None:
            raise RuntimeError("Scan start is unavailable")
        with self._setup_activity():
            await self._on_start()

    async def _confirm_mount(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Answer the pending working-directory mount asked for in the live view."""
        approved = self._record_mount_consent(payload)
        await self._begin_scan()
        return {"approved": approved}

    async def _send_message(self, payload: dict[str, Any]) -> dict[str, Any]:
        agent_id = self._required_string(payload, "agent_id")
        message = self._required_string(payload, "message")
        if self.coordinator is None:
            raise RuntimeError("Agent coordinator is unavailable")
        if self.scan_loop is None or self.scan_loop.is_closed():
            raise RuntimeError("Scan loop is not ready")
        self.live_view.record_user_message(agent_id, message)
        if self.scan_loop is asyncio.get_running_loop():
            delivered = await self.coordinator.send(
                agent_id,
                {"from": "user", "content": message, "type": "instruction"},
            )
        else:
            future = asyncio.run_coroutine_threadsafe(
                self.coordinator.send(
                    agent_id,
                    {"from": "user", "content": message, "type": "instruction"},
                ),
                self.scan_loop,
            )
            delivered = await asyncio.wrap_future(future)
        if not delivered:
            raise RuntimeError("Message could not be delivered")
        self.live_view.upsert_agent(agent_id, status="waiting", error_message=None)
        return {"sent": True}

    async def _open_viewer(self, _payload: dict[str, Any]) -> dict[str, Any]:
        def steer(agent_id: str, message: str) -> bool:
            from strix.interface.tui.backend.messages import send_user_message_to_agent

            return send_user_message_to_agent(
                coordinator=self.coordinator,
                loop=self.scan_loop,
                live_view=self.live_view,
                target_agent_id=agent_id,
                message=message,
                notify_changed=self.notify_changed,
                wait_for_delivery=True,
            )

        return self._show_report(steer)
