from typing import Any

from agents.memory import Session

from strix.storage import (
    open_agent_session as open_agent_session,
)
from strix.storage import (
    scrub_images_from_items as scrub_images_from_items,
)
from strix.storage import (
    session_write_lock as session_write_lock,
)

def workspace_file_lines(scan_config: dict[str, Any]) -> list[str]: ...
async def seed_initial_input(session: Session, initial_input: Any) -> bool: ...
async def replace_session_items(
    session: Session, new_items: list[Any], *, expected_len: int | None = None
) -> bool: ...
async def strip_all_images_from_session(session: Session) -> bool: ...
async def enforce_image_budget(session: Session, max_images: int) -> bool: ...
