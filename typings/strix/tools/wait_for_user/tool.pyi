from typing import Any

from agents import FunctionTool, RunContextWrapper

wait_for_user: FunctionTool

def _ctx(ctx: RunContextWrapper[Any]) -> dict[str, Any]: ...
