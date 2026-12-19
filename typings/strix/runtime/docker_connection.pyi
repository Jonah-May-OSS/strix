from dataclasses import dataclass
from typing import Any

DEFAULT_CONTEXT: str

@dataclass(frozen=True)
class DockerEndpoint:
    host: str | None
    source: str
    tls: Any = None
    @property
    def label(self) -> str: ...

class DockerConnectionError(RuntimeError):
    endpoint: DockerEndpoint
    cause: BaseException
    def __init__(self, endpoint: DockerEndpoint, cause: BaseException) -> None: ...
    @property
    def detail(self) -> str: ...

def resolve_docker_endpoint(environ: dict[str, str] | None = None) -> DockerEndpoint: ...
def connect_docker() -> Any: ...
