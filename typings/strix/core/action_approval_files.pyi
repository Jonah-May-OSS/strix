from typing import Any

from strix.storage import script_paths as script_paths

async def command_files(
    session: Any, args: dict[str, Any]
) -> tuple[dict[str, str], dict[str, int]]: ...
