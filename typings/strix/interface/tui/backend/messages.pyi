import asyncio
from collections.abc import Callable
from typing import Any

def send_user_message_to_agent(
    *,
    coordinator: Any,
    loop: asyncio.AbstractEventLoop | None,
    live_view: Any,
    target_agent_id: str,
    message: str,
    notify_changed: Callable[[], None] | None = None,
    wait_for_delivery: bool = False,
) -> bool: ...
def _log_delivery_failure(future: Any) -> None: ...
