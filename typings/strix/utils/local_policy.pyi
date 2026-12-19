from pathlib import Path
from typing import Any

from strix.interface.viewer.native import _ReportPipe
from strix.interface.viewer.native import executable as executable
from strix.interface.viewer.native import run_native as run_native

_display: _ReportPipe

def local_policy(operation: str, **fields: object) -> Any: ...
def process_environment(child: str) -> dict[str, str]: ...
def profile(path: Path, action: str, **fields: object) -> dict[str, Any] | None: ...
