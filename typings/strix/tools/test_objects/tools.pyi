from pathlib import Path
from typing import Any

from agents import FunctionTool

from strix.storage import RecordMirror

_store: RecordMirror
_objects: dict[str, dict[str, Any]]
register_test_object: FunctionTool

def hydrate_test_objects_from_disk(state_dir: Path) -> None: ...
def register(
    identifier: str,
    kind: str,
    source: str,
    agent_id: str | None = ...,
    *,
    agent_name: str | None = ...,
    details: Any = ...,
) -> bool: ...
def seed_provisioned_accounts(instructions: str) -> int: ...
def matching_test_objects(text: str) -> list[dict[str, str]]: ...
def with_registration_reminder(result: Any) -> Any: ...
