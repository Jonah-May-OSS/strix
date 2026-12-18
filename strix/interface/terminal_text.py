"""Apply the Rust escape table in-process so terminal output stays local."""

from __future__ import annotations

from functools import cache
from typing import TYPE_CHECKING, Any

from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from pathlib import Path

    from rich.console import Console


@cache
def _escapes() -> dict[int, str]:
    return {int(k): v for k, v in local_policy("escapes").items()}


def sanitize_terminal_text(value: object) -> str:
    return str(value).translate(_escapes())


def terminal_markup(value: object) -> str:
    """Insert a local value into trusted Rich markup as literal text."""
    from rich.markup import escape  # noqa: PLC0415

    return escape(sanitize_terminal_text(value))


def print_account(
    console: Console,
    view: str,
    record: dict[str, Any],
    *,
    show: bool = False,
    external: bool = False,
    path: Path | None = None,
) -> None:
    """Render the native account plan without passing identifiers or secrets to the worker."""
    from rich.text import Text  # noqa: PLC0415

    def names(key: str) -> list[str]:
        value = record.get(key)
        if not isinstance(value, list):
            return []
        return [s for s in value if isinstance(s, str)]

    def label(key: str, fallback: str = "") -> str:
        value = record.get(key)
        if key == "expires_at" and type(value) in (int, float) and value:
            return str(value)
        return value if isinstance(value, str) and value else fallback

    scopes = names("scopes")
    ceiling = names("scope_ceiling")
    values = {
        "organization": label("organization_name", label("organization_id")),
        "id": label("organization_id", "unknown"),
        "device": label("device_name", "this device"),
        "email": label("email"),
        "expires": label("expires_at"),
        "platform": label("app_url"),
        "path": path,
        "profile": label("scope_profile", "custom").replace("_", " ").title(),
        "scopes": scopes,
        "ceiling": ceiling,
    }
    plan = local_policy(
        "session_display",
        data={
            "view": view,
            "show": show,
            "external": external,
            "granted": len(scopes),
            "ceiling": len(ceiling),
            **{k: bool(values[k]) for k in ("email", "organization", "expires", "platform")},
        },
    )
    for fragments in plan:
        line = Text()
        for style, part in fragments:
            if isinstance(part, str):
                text = part
            else:
                value = values[part["field"]]
                text = sanitize_terminal_text(" ".join(value) if isinstance(value, list) else value)
            line.append(text, style=style or None)
        console.print(line)
