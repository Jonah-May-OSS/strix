from pathlib import Path

from strix.tools.mcp.config import McpConnectionConfig

def load_user_mcp_configs(path: Path | None = None) -> list[McpConnectionConfig]: ...
