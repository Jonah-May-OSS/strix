from typing import Any

from agents import FunctionTool

finish_scan: FunctionTool

def _coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]: ...
