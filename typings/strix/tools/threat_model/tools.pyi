from pathlib import Path
from typing import Any

from agents import FunctionTool, RunContextWrapper

from strix import storage

_store: storage.RecordMirror
_MODELS: dict[str, dict[str, Any]]
get_threat_model: FunctionTool
save_threat_model: FunctionTool
amend_threat_model: FunctionTool
_local_directory = storage._local_directory
_remote_authority = storage._remote_authority
_normalize_remote_target = storage._normalize_remote_target
_normalize_git_remote = storage._normalize_git_remote
_target_identity = storage._target_identity
_snap_to_scan_target = storage._snap_to_scan_target
_resolve_target = storage._resolve_target
_get_impl = _store.lookup_document
_save_impl = _store.save_document
_amend_impl = _store.amend_document

def hydrate_threat_models_from_disk(state_dir: Path) -> None: ...
def _caller_agent_name(ctx: RunContextWrapper[Any]) -> str | None: ...
def _scan_targets(ctx: RunContextWrapper[Any]) -> list[str]: ...
