"""Per-run coverage ledger — mirrored to {state_dir}/coverage.json.

Findings answer "what did we find". Coverage answers "what did we look at,
and how did each one close" — the negative space a client report needs in
order to be trustworthy. Every agent records the surfaces it reviewed; the
root agent reconciles them at the end of the scan.

Entries here are **agent-reported**: an agent's own account of what it
assessed. ``strix.report.coverage`` pairs them with machine-observed facts
(which agents ran, which skills they carried, how the run terminated) and
labels the provenance of each, so a reader can tell a self-report from an
observation. The runtime mirror under ``{state_dir}`` exists for resume; the
client-facing artifact is ``{run_dir}/coverage.json``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from strix import storage


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)


_coverage_storage: dict[str, dict[str, Any]] = {}
_coverage_lock = threading.RLock()
_coverage_path: Path | None = None
_ENTRY_ID_GENERATION_ATTEMPTS = 1024
VALID_OUTCOMES = storage.VALID_OUTCOMES
_caller_identity = storage.record_author
_validate = storage.validate_coverage


def _generate_entry_id() -> str | None:
    return storage.unused_record_id(_coverage_storage, uuid.uuid4, _ENTRY_ID_GENERATION_ATTEMPTS)


def hydrate_coverage_from_disk(state_dir: Path) -> None:
    global _coverage_path  # noqa: PLW0603
    with _coverage_lock:
        _coverage_path = state_dir / "coverage.json"
        storage.restore_records(_coverage_storage, _coverage_path, logger)


def _persist_locked() -> None:
    """Mirror the ledger to disk. Callers must already hold ``_coverage_lock``.

    Serialization and the rename happen in one critical section. Releasing
    the lock in between would let a writer holding an older serialization win
    the rename and silently roll back a concurrent agent's entry, so the
    ledger would hydrate short on resume.
    """
    storage.persist_records(_coverage_storage, _coverage_path, logger)


def get_coverage_entries() -> list[dict[str, Any]]:
    """Return every coverage entry, newest last. Used by ``finish_scan``."""
    with _coverage_lock:
        return storage.coverage_entries(_coverage_storage)


def outcome_counts() -> dict[str, int]:
    return storage.outcome_counts(get_coverage_entries())


def _record_impl(
    *,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    with _coverage_lock:
        result = storage.insert_entry(
            _coverage_storage,
            _generate_entry_id,
            surface=surface,
            risk_area=risk_area,
            outcome=outcome,
            evidence=evidence,
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if result["success"]:
            _persist_locked()
            logger.info(
                "Coverage recorded: id=%s outcome=%s surface=%s",
                result["entry_id"],
                result["outcome"],
                surface.strip(),
            )
        return result


def _update_impl(
    *,
    entry_id: str,
    outcome: str,
    evidence: str,
    agent_id: str | None,
    agent_name: str | None,
) -> dict[str, Any]:
    with _coverage_lock:
        result = storage.revise_entry(
            _coverage_storage,
            entry_id=entry_id,
            outcome=outcome,
            evidence=evidence,
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if result["success"]:
            _persist_locked()
            key = result["entry_id"]
            logger.info(
                "Coverage updated: id=%s %s -> %s surface=%s",
                key,
                result["previous_outcome"],
                result["outcome"],
                _coverage_storage[key].get("surface", ""),
            )
        return result


def _list_impl(
    *, outcome: str | None, surface: str | None, caller_agent_id: str | None
) -> dict[str, Any]:
    return storage.coverage_listing(
        get_coverage_entries(), outcome=outcome, surface=surface, caller_agent_id=caller_agent_id
    )


@function_tool(timeout=30)
async def record_coverage(
    ctx: RunContextWrapper,
    surface: str,
    risk_area: str,
    outcome: str,
    evidence: str = "",
) -> str:
    """Record that you reviewed a surface, and how that review closed.

    A scan that only reports findings cannot answer the question every
    client asks: *what did you actually check?* This tool captures that
    negative space. Record an entry whenever you finish assessing a
    surface for a risk — including (especially including) when you found
    nothing.

    Record coverage as you go, not in a batch at the end. Entries are
    shared across every agent in the scan, and the root agent reconciles
    them into the final report.

    Coverage is not append-only bookkeeping: if this surface and risk
    already have an entry — yours or another agent's — this call is
    rejected and returns that entry's id, because two rows for one
    surface leave the report showing a stale conclusion next to its
    replacement. Call ``update_coverage`` on the id it hands you
    instead. Resolving somebody else's ``needs_follow_up`` is exactly
    that case.

    **Outcomes** (pick exactly one):

    - ``reported`` — you confirmed an issue and filed a report for it.
    - ``no_issue_found`` — you tested this properly and found nothing.
    - ``ruled_out`` — you had a specific candidate and disproved it. The
      ``evidence`` must name the control that makes it safe, at a
      location, and confirm it runs on every attacker-reachable path.
      "It looked fine" is not ``ruled_out``.
    - ``not_applicable`` — this risk cannot apply here (e.g. no XML
      parsing on a surface, so no XXE). Say why in ``evidence``.
    - ``needs_follow_up`` — plausible but unresolved: you could not
      confirm it and could not name a control that rules it out. This is
      a legitimate outcome. Use it rather than quietly dropping a
      candidate, and name the gap in ``evidence`` (missing credentials,
      service you could not start, unconfirmed reachability).

    Never use ``no_issue_found`` or ``ruled_out`` to close something you
    were simply unsure about — that is ``needs_follow_up``. Missing
    information is not proof of safety.

    Args:
        surface: What you reviewed — an endpoint, route, parameter,
            file, component, or host (e.g. ``"POST /api/orders/{id}"``,
            ``"src/auth/session.py"``, ``"admin dashboard"``).
        risk_area: What you were testing it for (e.g. ``"IDOR /
            object-level authorization"``, ``"SQL injection"``,
            ``"SSRF"``).
        outcome: One of ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
        evidence: How you know. Required for ``ruled_out``,
            ``not_applicable``, and ``needs_follow_up``; recommended
            otherwise. Keep it to a sentence or two — name the control,
            the test performed, or the missing piece.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _record_impl,
        surface=surface,
        risk_area=risk_area,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def update_coverage(
    ctx: RunContextWrapper,
    entry_id: str,
    outcome: str,
    evidence: str = "",
) -> str:
    """Change how an already-recorded surface closed.

    Coverage is shared across the whole agent tree, and a surface's
    state is not final when it is first written. Use this whenever
    later work changes the answer:

    - You picked up someone's ``needs_follow_up`` and resolved it —
      move it to ``reported``, ``ruled_out``, or ``no_issue_found``.
    - You had the credentials or running service the original agent
      lacked, and could finally test it properly.
    - You found the control that rules a candidate out, at a location,
      on every attacker-reachable path.
    - You went the other way: something recorded ``no_issue_found`` or
      ``ruled_out`` turns out to be exploitable, or the control you see
      does not cover the path you found. Move it back.

    The surface and risk area stay fixed — this is the same review,
    reaching a different conclusion. Do not record a fresh entry for a
    surface that already has one; that leaves a stale open item next to
    its own resolution. Find the id with ``list_coverage`` (filter by
    ``surface``), then update it.

    The previous outcome, evidence, and author are kept as history, so
    the ledger still shows that the surface was once open and who
    closed it.

    Args:
        entry_id: The id of the entry to update, from ``list_coverage``.
        outcome: The new outcome — ``reported`` / ``no_issue_found`` /
            ``ruled_out`` / ``not_applicable`` / ``needs_follow_up``.
        evidence: How you know, now. Required for ``ruled_out``,
            ``not_applicable``, and ``needs_follow_up``. Say what
            changed, not just what you concluded — the reader needs to
            know why this closed differently the second time.
    """
    agent_id, agent_name = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _update_impl,
        entry_id=entry_id,
        outcome=outcome,
        evidence=evidence,
        agent_id=agent_id,
        agent_name=agent_name,
    )
    return json.dumps(result, ensure_ascii=False, default=str)


@function_tool(timeout=30)
async def list_coverage(
    ctx: RunContextWrapper,
    outcome: str | None = None,
    surface: str | None = None,
) -> str:
    """List coverage entries recorded so far in this scan.

    **For the orchestrator / root agent.** Use it to see which surfaces
    have been assessed, spot gaps before finishing, and pull the
    unresolved ``needs_follow_up`` rows into the final report. Leaf
    agents should record their own coverage and get on with testing.

    Returns each entry with its ``surface``, ``risk_area``, ``outcome``,
    evidence preview, and the agent that recorded it, plus
    ``outcome_counts`` across the whole scan.

    Args:
        outcome: Optional filter — one of ``reported`` /
            ``no_issue_found`` / ``ruled_out`` / ``not_applicable`` /
            ``needs_follow_up``. Filter on ``needs_follow_up`` before
            finishing the scan to see what is still open.
        surface: Optional case-insensitive substring filter on the
            surface name.
    """
    caller_agent_id, _ = _caller_identity(ctx)
    result = await asyncio.to_thread(
        _list_impl, outcome=outcome, surface=surface, caller_agent_id=caller_agent_id
    )
    return json.dumps(result, ensure_ascii=False, default=str)
