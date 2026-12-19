from typing import Any

PROTOCOL_VERSION: int
PROTOCOL_CAPABILITIES: tuple[str, ...]
MAX_COMMAND_BYTES: int
MAX_COLLECTION_FRAME_BYTES: int

class ProtocolHandshakeError(RuntimeError): ...

def envelope(
    message_type: str, payload: dict[str, Any], *, request_id: str | None = None
) -> dict[str, Any]: ...
def validate_ready(raw: bytes) -> None: ...
def structured_error(exc: Exception) -> dict[str, object]: ...
