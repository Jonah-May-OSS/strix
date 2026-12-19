from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import docker  # type: ignore[import-untyped, unused-ignore]
from docker.context import ContextAPI  # type: ignore[import-untyped, unused-ignore]
from docker.context.config import (  # type: ignore[import-untyped, unused-ignore]
    get_current_context_name,
)
from docker.errors import DockerException  # type: ignore[import-untyped, unused-ignore]

from strix.runtime.status import error_detail, root_cause


DEFAULT_CONTEXT = "default"


@dataclass(frozen=True)
class DockerEndpoint:
    """Where strix talks to Docker and how that address was chosen."""

    host: str | None
    source: str
    tls: Any = None

    @property
    def label(self) -> str:
        return f"{self.host} ({self.source})" if self.host else self.source


class DockerConnectionError(RuntimeError):
    """The daemon at ``endpoint`` could not be reached."""

    def __init__(self, endpoint: DockerEndpoint, cause: BaseException) -> None:
        self.endpoint = endpoint
        self.cause = root_cause(cause)
        super().__init__(f"Cannot connect to Docker at {endpoint.label}: {self.detail}")

    @property
    def detail(self) -> str:
        return error_detail(self.cause)


def resolve_docker_endpoint(environ: dict[str, str] | None = None) -> DockerEndpoint:
    """``DOCKER_HOST``, else the current docker context, else the SDK default."""
    env = os.environ if environ is None else environ
    host = env.get("DOCKER_HOST", "").strip()
    if host:
        return DockerEndpoint(host, "DOCKER_HOST")

    name = get_current_context_name()
    if name == DEFAULT_CONTEXT:
        return DockerEndpoint(None, "default socket")

    source = f"docker context '{name}'"
    try:
        context = ContextAPI.get_context(name)
    except DockerException as exc:
        raise DockerConnectionError(DockerEndpoint(None, source), exc) from exc
    if context is None:
        missing = DockerException(f"{source} is selected but does not exist")
        raise DockerConnectionError(DockerEndpoint(None, source), missing)
    return DockerEndpoint(context.Host, source, context.TLSConfig)


def connect_docker() -> Any:
    """Return a ``docker.DockerClient`` for the resolved endpoint or raise DockerConnectionError."""
    endpoint = resolve_docker_endpoint()
    try:
        if endpoint.source == "DOCKER_HOST" or endpoint.host is None:
            return docker.from_env()  # also reads DOCKER_TLS_VERIFY and DOCKER_CERT_PATH
        return docker.DockerClient(base_url=endpoint.host, tls=endpoint.tls or False)
    except DockerException as exc:
        raise DockerConnectionError(endpoint, exc) from exc
