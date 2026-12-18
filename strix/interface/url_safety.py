"""Local-only validation of links supplied by remote services."""

from __future__ import annotations

from strix.utils.local_policy import local_policy


def is_safe_web_url(
    value: object, *, trusted_origin: str | None = None, require_trusted_origin: bool = False
) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return (
            local_policy(
                "link",
                value=value,
                trusted_origin=trusted_origin,
                require_trusted_origin=require_trusted_origin,
            )
            is True
        )
    except OSError:
        return False
