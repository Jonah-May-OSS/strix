from collections.abc import Awaitable, Callable

from strix.storage import bound_text as bound_text

type SpillWriter = Callable[[str, str], Awaitable[str | None]]
WORKSPACE_SPILL_DIR: str

def configure_spill_writer(writer: SpillWriter | None) -> None: ...
async def bound_and_store(text: str, *, max_lines: int, max_bytes: int) -> str: ...
