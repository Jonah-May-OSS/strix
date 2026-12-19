"""Per-run registry of objects the test owns — mirrored to {state_dir}/test_objects.json
and, for people, to test_objects.csv beside the report.

Agents register what they create on the target; the scan seeds the accounts it
was given. The action-approval guard reads it to tell the test's own objects
from pre-existing ones.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix import storage
from strix.report.writer import append_object_csv, clean_object_details


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

_MIN_IDENTIFIER_CHARS = 3
_MAX_IDENTIFIER_CHARS = 200
_MAX_MATCHES = 20
_ISSUED_IDENTIFIER_RE = re.compile(r"[0-9@]")
_clean_details = clean_object_details

# A bare 201 status in tool output, not one inside an address, version or id.
_CREATED_RE = re.compile(r"(?<![\w.,:/-])201(?![\w.,:/-])")
_REGISTRATION_REMINDER = (
    "Note: this output shows HTTP 201 Created. If this test just created objects on the "
    "target, your next call must be register_test_object with every identifier returned, "
    "all in one call. Register identifiers only, never secrets, tokens or passwords. "
    "Ignore this if nothing was created or they are already registered."
)

_objects: dict[str, dict[str, Any]] = {}
_lock = threading.RLock()
_path: Path | None = None


def hydrate_test_objects_from_disk(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    with _lock:
        _path = state_dir / "test_objects.json"
        storage.restore_inventory(_objects, _path, logger)


def _persist() -> None:
    storage.persist_records(_objects, _path, logger)


def _append_csv_row(identifier: str, entry: dict[str, Any]) -> None:
    if _path is None:
        return
    path = _path.parent.parent / "test_objects.csv"
    try:
        append_object_csv(path, identifier, entry)
    except OSError:
        logger.exception("test objects export to %s failed", path)


def register(
    identifier: str,
    kind: str,
    source: str,
    agent_id: str | None = None,
    *,
    agent_name: str | None = None,
    details: Any = None,
) -> bool:
    """Add one identifier; return False when it is unusable."""
    identifier = identifier.strip()
    if not _MIN_IDENTIFIER_CHARS <= len(identifier) <= _MAX_IDENTIFIER_CHARS:
        return False
    # An agent's entry must name one object the target issued (an id, an email, a numbered
    # name). A bare word such as "users" or "admin" names a whole table, route or role.
    if source == "agent" and not _ISSUED_IDENTIFIER_RE.search(identifier):
        return False
    with _lock:
        if identifier not in _objects:
            entry = {
                "kind": kind.strip() or "object",
                "source": source,
                "agent_id": agent_id,
                "agent_name": agent_name,
                "details": _clean_details(details),
                "created_at": datetime.now(UTC).isoformat(),
            }
            _objects[identifier] = entry
            _persist()
            _append_csv_row(identifier, entry)
    return True


def seed_provisioned_accounts(instructions: str) -> int:
    """Register the accounts named in a structured credentials block.

    Credentials written as prose cannot be told from the rest of the instructions,
    so the agent registers those itself before it first uses them.
    """
    names = re.findall(r"<username>\s*([^<\s][^<]*?)\s*</username>", instructions or "")
    return sum(register(name, "account", "provisioned") for name in names)


def matching_test_objects(text: str) -> list[dict[str, str]]:
    """Registered identifiers that appear in ``text`` as whole tokens."""
    with _lock:
        entries = list(_objects.items())
    matches = []
    for identifier, entry in entries:
        if re.search(rf"(?<![\w@.-]){re.escape(identifier)}(?![\w@-])", text):
            matches.append(
                {"identifier": identifier, "kind": entry["kind"], "source": entry["source"]}
            )
        if len(matches) >= _MAX_MATCHES:
            break
    return matches


def with_registration_reminder(result: Any) -> Any:
    """Append a registration reminder to shell output that reports a 201 Created."""
    if isinstance(result, str) and _CREATED_RE.search(result):
        return f"{result}\n{_REGISTRATION_REMINDER}"
    return result


@function_tool(timeout=30, strict_mode=False)
async def register_test_object(
    ctx: RunContextWrapper,
    identifiers: list[str],
    kind: str,
    details: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Record objects you just created on the target as this test's own.

    Call this right after a create succeeds (an account you registered, a
    record, file, role, key or tenant you added), with the identifiers the
    target returned. Later actions on registered objects are recognized as
    work on test data. Register only what this test created; never an object
    that existed before the test or belongs to someone else.

    Args:
        identifiers: IDs, emails, usernames or names exactly as the target uses them.
            Identifiers only, never secrets, tokens or passwords. A bare word with no
            digit or "@" (a table, route or role name) is not accepted.
        kind: What they are, e.g. "account", "record", "file", "role".
        details: What the target returned about each object, keyed by its identifier, so
            the scan's record shows what was left behind. Pass every plain attribute you
            know, e.g. {"qa7f3@example.com": {"username": "qa7f3", "email":
            "qa7f3@example.com", "user_id": "Xk29dLq0", "role": "customer",
            "created_via": "POST /api/users"}}. Never passwords, tokens or keys.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    agent_id = inner.get("agent_id") if isinstance(inner.get("agent_id"), str) else None
    names = getattr(inner.get("coordinator"), "names", None)
    agent_name = names.get(agent_id) if isinstance(names, dict) and agent_id else None
    per_object = details if isinstance(details, dict) else {}

    def _run() -> list[str]:
        return [
            i
            for i in identifiers
            if register(
                i,
                kind,
                "agent",
                agent_id,
                agent_name=agent_name,
                details=per_object.get(i) or per_object.get(i.strip()),
            )
        ]

    added = await asyncio.to_thread(_run)
    return json.dumps({"success": bool(added), "registered": added})
