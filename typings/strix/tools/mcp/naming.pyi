from dataclasses import dataclass
from typing import Any

from strix.tools.mcp.registry import McpConnectionState

@dataclass(frozen=True)
class McpConnectionSummary:
    name: str
    purpose: str | None
    tool_count: int
    provider: str | None = ...
    state: McpConnectionState = ...

@dataclass(frozen=True)
class McpConnectionStatus:
    name: str
    provider: str | None
    tool_count: int
    dead: bool
    state: McpConnectionState

def connection_views[T](entries: dict[str, Any], factory: type[T], *, status: bool) -> list[T]: ...
def namespaced_tool_name(connection: str, tool: str) -> str: ...
