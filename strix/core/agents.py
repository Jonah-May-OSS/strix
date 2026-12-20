"""SDK-native state for Strix's addressable agent graph."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING, Any, Literal, cast

from strix import storage
from strix.core.sessions import session_write_lock


if TYPE_CHECKING:
    from agents.items import TResponseInputItem


logger = logging.getLogger(__name__)

Status = Literal["running", "waiting", "completed", "stopped", "crashed", "failed", "budget_paused"]

BudgetPolicy = Literal["stop", "pause"]

TERMINAL_STATUSES = storage.TERMINAL_STATUSES
ACTIVE_STATUSES = storage.ACTIVE_STATUSES
WaitKind = Literal["user", "agents", "stalled"]
AgentRuntime = storage.AgentRuntime


class AgentCoordinator(storage.BudgetState):
    """Single owner for graph state, SDK runtimes, messages, and resume snapshots."""

    def __init__(self) -> None:
        self._init_records()

    async def resume_from_budget_pause(self, *, exclude: str | None = None) -> None:
        """Legacy interactive resume: extend by the original budget and nudge agents."""
        async with self._lock:
            if not self._budget_paused:
                return
            self._budget_paused = False
            paused = [aid for aid, status in self.statuses.items() if status == "budget_paused"]
        if self._extend_budget is not None:
            self._extend_budget()
        for aid in paused:
            await self.set_status(aid, "waiting")
            if aid != exclude:
                await self.send(
                    aid,
                    {
                        "from": "system",
                        "type": "budget_extended",
                        "content": (
                            "[Budget] The user extended the scan budget \u2014 continue your "
                            "current task."
                        ),
                    },
                )

    async def mark_running(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id in self.statuses:
                self._set_running_locked(agent_id)
        await self._maybe_snapshot()

    async def resume_silent_user_wait(self, agent_id: str) -> bool:
        """Undo a park on the user, unless the agent's state has moved on since.

        Returns False without touching anything when the agent is no longer
        waiting on the user (a stop or a delivered message got there first).
        """
        async with self._lock:
            if self.statuses.get(agent_id) != "waiting" or self.wait_kinds.get(agent_id) != "user":
                return False
            self._set_running_locked(agent_id)
        await self._maybe_snapshot()
        return True

    async def send(
        self, target_agent_id: str, message: dict[str, Any], *, interrupt: bool = True
    ) -> bool:
        """Queue a user/peer message in the target's mailbox and wake it.

        Returns False when nothing will ever read the message: the target is
        unknown, or it is terminal and its loop does not park for wake-ups.
        """
        from_user = message.get("from") == "user"
        if (
            from_user
            and self._budget_paused
            and not self._operator_paused
            and self._budget_policy != "pause"
        ):
            await self.resume_from_budget_pause(exclude=target_agent_id)
        if from_user and self._pause_reason is not None:
            await self.lift_provider_pause()
        async with self._lock:
            if target_agent_id not in self.statuses:
                logger.debug("agent.send dropped unknown target=%s", target_agent_id)
                return False
            if self._unreachable_locked(target_agent_id):
                logger.info(
                    "agent.send dropped: target=%s is %s and cannot be woken",
                    target_agent_id,
                    self.statuses[target_agent_id],
                )
                return False
            runtime = self.runtimes.setdefault(target_agent_id, AgentRuntime())
            runtime.mailbox.append(dict(message))
            self.pending_counts[target_agent_id] = self.pending_counts.get(target_agent_id, 0) + 1
            if from_user:
                runtime.user_wake_required = False
                self.errors.pop(target_agent_id, None)
                self.wait_kinds.pop(target_agent_id, None)
                self.recovery_counts.pop(target_agent_id, None)
                self.idle_resume_counts.pop(target_agent_id, None)
                self._parent_notified.discard(target_agent_id)
                held = self._operator_paused and self.statuses[target_agent_id] == "budget_paused"
                if not held:
                    self.statuses[target_agent_id] = "waiting"
            runtime.wake.set()
            stream = runtime.stream
            interrupt_on_message = runtime.interrupt_on_message
        if stream is not None and interrupt and interrupt_on_message:
            pending_approval = self.action_approvals is not None and any(
                item["agent_id"] == target_agent_id for item in self.action_approvals.pending()
            )
            stream.cancel(mode="after_turn" if pending_approval else "immediate")
        await self._maybe_snapshot()
        return True

    async def wait_for_message(self, agent_id: str, *, timeout: float | None = None) -> bool:
        """Wait until a message is ready for ``agent_id``; False on ``timeout``."""
        while True:
            async with self._lock:
                runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
                reserve_exit = self._reserve_stopped and self.parent_of.get(agent_id) is not None
                pending_ready = (
                    self.pending_counts.get(agent_id, 0) > 0 and not runtime.user_wake_required
                )
                if self._budget_stopped or reserve_exit or pending_ready:
                    return True
                wake = runtime.wake
                wake.clear()
            if timeout is None:
                await wake.wait()
            else:
                try:
                    await asyncio.wait_for(wake.wait(), timeout)
                except TimeoutError:
                    return False

    async def consume_pending(
        self,
        agent_id: str,
        *,
        include_items: bool = False,
    ) -> tuple[int, list[Any]]:
        """Drain the agent's mailbox into its own SDK session."""
        async with self._lock:
            runtime = self.runtimes.setdefault(agent_id, AgentRuntime())
            queued = list(runtime.mailbox)
            runtime.mailbox.clear()
            count = max(self.pending_counts.get(agent_id, 0), len(queued))
            self.pending_counts[agent_id] = 0
            session = runtime.session
        if count <= 0:
            return 0, []
        items = [self._message_to_session_item(m) for m in queued]
        if items:
            if session is None:
                logger.warning(
                    "agent %s has no SDK session attached; %d queued messages were not persisted",
                    agent_id,
                    len(items),
                )
            else:
                try:
                    async with session_write_lock(session):
                        await session.add_items(items)
                except Exception:
                    logger.exception(
                        "failed to append %d queued messages to the session of %s",
                        len(items),
                        agent_id,
                    )
        await self._maybe_snapshot()
        if not include_items:
            return count, []
        return count, items

    def _message_to_session_item(self, message: dict[str, Any]) -> TResponseInputItem:
        sender = str(message.get("from", "unknown"))
        content = str(message.get("content", ""))
        if sender == "user":
            return cast("TResponseInputItem", {"role": "user", "content": content})
        sender_name = self.names.get(sender, sender)
        msg_type = message.get("type", "information")
        priority = message.get("priority", "normal")
        return cast(
            "TResponseInputItem",
            {
                "role": "user",
                "content": (
                    f"[Message from {sender_name} ({sender}) | type={msg_type} "
                    f"| priority={priority}]\n{content}"
                ),
            },
        )


def coordinator_from_context(ctx: dict[str, Any]) -> AgentCoordinator | None:
    coordinator = ctx.get("coordinator")
    return coordinator if isinstance(coordinator, AgentCoordinator) else None
