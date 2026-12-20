from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NamedTuple

from strix.tools.mcp.registry import McpConnectionState, McpRegistry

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

class McpCallInfo(NamedTuple):
    connection: str
    tool: str
    provider: str | None

def resolve_mcp_call(
    tool_name: str, args: dict[str, Any], registry: McpRegistry | None = None
) -> McpCallInfo | None: ...

class RegistryView:
    def summaries(self) -> list[McpConnectionSummary]: ...
    def statuses(self) -> list[McpConnectionStatus]: ...
    def set_status_sink(self, sink: Callable[[], None] | None) -> None: ...
    async def close(self) -> None: ...
    def __len__(self) -> int: ...
    def __bool__(self) -> bool: ...
