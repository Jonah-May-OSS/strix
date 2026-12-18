"""Output rendering for `strix cloud` commands."""

from __future__ import annotations

import json
import sys
from itertools import islice
from typing import TYPE_CHECKING, Any, TypeGuard

from rich.markup import escape
from rich.table import Table

from strix.interface.terminal_text import sanitize_terminal_text
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from rich.console import Console


_MAX_CELL_LENGTH = 60
_MAX_DETAIL_FIELDS = 36
_MAX_NESTED_PREVIEW = 5
_NARROW_TABLE_WIDTH = 120


def _is_record(value: object) -> TypeGuard[dict[str, Any]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[Any]]:
    return isinstance(value, list)


def json_mode(*, flag: bool) -> bool:
    """JSON output is on when the flag is set or when stdout is not a terminal."""
    return flag or not sys.stdout.isatty()


def emit(  # noqa: PLR0911, PLR0912
    console: Console,
    data: Any,
    *,
    as_json: bool,
    row_numbers: bool = False,
    omit_columns: frozenset[str] = frozenset(),
    hint: str | None = None,
    view: str | None = None,
    warning: str | None = None,
) -> None:
    if as_json:
        sys.stdout.write(json.dumps(data, indent=2, default=str) + "\n")
        return
    if warning:
        console.print(f"[bold yellow]Save this now:[/] {escape(sanitize_terminal_text(warning))}")
    plan, rows = _presentation(data, view)
    special = plan["special"]
    if special == "frequency":
        _print_scan_frequency(console, data, rows)
        return
    if _is_record(data):
        renderer = {
            "manifest": _print_source_manifest,
            "analytics": _print_analytics,
            "supply": _print_supply_chain_summary,
            "credentials": _print_chat_credentials,
        }.get(special)
        if renderer:
            renderer(console, data)
            return
        detail = data.get(plan["detail"]) if plan["detail"] else None
        if _is_record(detail):
            _print_detail(console, _detail_envelope_record(detail, view))
            return
        if special == "integrations":
            combined = _integration_rows(data)
            if combined is not None:
                rows = combined
    if special == "users":
        users = _test_user_rows(data)
        if users is not None:
            rows = users
    if rows is not None:
        if plan["kind"]:
            rows = _report_rows(plan["kind"], rows)
        _print_table(
            console,
            rows,
            row_numbers=row_numbers and not plan["guidance"],
            omit_columns=omit_columns.union(plan["omit"]),
            hint=_combine_hints(plan["guidance"], plan["hint"], hint, plan["pagination"]),
            view=view,
        )
        return
    if isinstance(data, str):
        console.print(sanitize_terminal_text(data), markup=False)
        return
    if _is_record(data):
        _print_detail(console, data)
        return
    console.print_json(json.dumps(data, default=str))


def _presentation(
    data: Any, view: str | None
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    """Describe collections without forwarding their contents to select a view."""
    slots: list[list[dict[str, Any]]] = []

    def slot(value: Any) -> tuple[int, int] | None:
        if not _is_list(value) or not all(_is_record(row) for row in value):
            return None
        slots.append(value)
        return len(slots) - 1, len(value)

    def describe(value: Any, depth: int = 0) -> dict[str, Any]:
        if not _is_record(value):
            return {"direct": slot(value)}
        fields = []
        children = []
        for name, child in value.items():
            fields.append((name, slot(child)))
            if (
                depth < 24
                and _is_record(child)
                and (name in {"data", "result"} or view == "GET /analytics/scan-frequency")
            ):
                children.append((name, describe(child, depth + 1)))
        page_keys = ("total", "total_items", "page", "total_pages", "has_next", "offset", "limit")
        pages = [
            {k: page[k] for k in page_keys if isinstance(page.get(k), int)}
            for page in (value.get("meta"), value.get("pagination"))
            if _is_record(page)
        ]
        return {"fields": fields, "children": children, "pages": pages}

    plan = local_policy(
        "presentation", view=view or "", data=describe(data), meta=_hint_metadata(data, view)
    )
    index = plan["slot"]
    return plan, slots[index] if index is not None else None


def _records_at_key(data: Any, key: str) -> list[dict[str, Any]] | None:
    """Extract one deliberate collection even when an envelope has other lists."""
    value = data.get(key) if _is_record(data) else data
    if not _is_list(value) or not all(_is_record(item) for item in value):
        return None
    return list(value)


def _detail_envelope_record(data: dict[str, Any], view: str | None) -> dict[str, Any]:
    record = dict(data)
    if view == "GET /webhooks/{webhookId}" and not record.get("business_unit"):
        record["business_unit"] = "all organization"
    if view == "GET /chat/{chatId}":
        record["sandbox_attached"] = bool(record.pop("sandbox_api_url", False))
    return record


def _hint_metadata(data: Any, view: str | None) -> dict[str, Any]:
    if not _is_record(data) or not view:
        return {}
    keys = {
        "GET /scans/{scanId}/trace": ("scan_id", "has_more", "cursor", "note"),
        "GET /scans/{scanId}/retests": ("total", "completed", "running"),
        "GET /pr-reviews": ("counts",),
        "GET /pr-reviews/findings": ("stats",),
        "GET /domains/{domainId}/test-users/{userId}/inbox": ("address",),
    }.get(view, ())
    meta = {key: data[key] for key in keys if key in data}
    if view == "GET /knowledge/repos/{repo}/entries":
        profile = data.get("profile")
        if _is_record(profile):
            meta["profile"] = profile.get("title") or "present"
        policies = data.get("policies")
        if _is_list(policies):
            meta["policies"] = len(policies)
    return meta


def _combine_hints(*hints: str | None) -> str | None:
    combined = " ".join(hint.strip() for hint in hints if hint and hint.strip())
    return combined or None


def _test_user_rows(data: Any) -> list[dict[str, Any]] | None:
    records = _records_at_key(data, "items")
    if records is None:
        return None
    checks = data.get("auth_checks") if _is_record(data) else None
    rows: list[dict[str, Any]] = []
    for record in records:
        row = dict(record)
        row["password"] = "set" if record.get("has_password") else "not set"
        method = str(record.get("mfa_method") or "none")
        if method == "totp":
            row["mfa"] = "totp (secret set)" if record.get("has_totp_secret") else "totp (missing)"
        elif method in {"email_otp", "magic_link"}:
            address = str(record.get("mfa_email") or "address missing")
            row["mfa"] = f"{method}: {address}"
        elif record.get("has_totp_secret"):
            row["mfa"] = "none (TOTP secret stored)"
        else:
            row["mfa"] = "none"

        check: Any = None
        if _is_record(checks):
            check = checks.get(str(record.get("id") or ""))
        elif _is_list(checks):
            check = next(
                (
                    candidate
                    for candidate in checks
                    if _is_record(candidate) and candidate.get("test_user_id") == record.get("id")
                ),
                None,
            )
        if _is_record(check):
            status = str(check.get("status") or "unknown")
            failure = str(check.get("failure_code") or "").strip()
            row["verification"] = f"{status}: {failure}" if failure else status
        else:
            row["verification"] = "not checked"
        rows.append(row)
    return rows


def _report_rows(kind: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not records:
        return records
    # Keep token material and raw credentials outside the display worker.
    columns = {
        "token": ("rbac_scopes", "revoked_at", "expires_at"),
        "member": ("scopes",),
        "integration": ("account_email", "account_login"),
    }.get(kind)
    projected = [{k: row.get(k) for k in columns} for row in records] if columns else records
    patches = local_policy("cloud_rows", view=kind, records=projected)
    return [record | patch for record, patch in zip(records, patches, strict=True)]


def _credential_summary_rows(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    records = _records_at_key(data, key) or []
    rows: list[dict[str, Any]] = []
    for record in records:
        row = dict(record)
        row["password"] = "set" if record.get("has_password") else "not set"
        row["totp"] = "set" if record.get("has_totp_secret") else "not set"
        rows.append(row)
    return rows


def _print_chat_credentials(console: Console, data: dict[str, Any]) -> None:
    """Render attached and attachable credential metadata without exposing secrets."""
    sections = (
        (
            "Attached credentials",
            _credential_summary_rows(data, "credentials"),
            "chat_credentials_attached",
            None,
        ),
        (
            "Available saved test users",
            _credential_summary_rows(data, "available_test_users"),
            "chat_credentials_test_users",
            "Attach one with `strix cloud chat credentials set CHAT_ID --test-user-ids ID`.",
        ),
        (
            "Credentials from requested scans",
            _credential_summary_rows(data, "available_scan_credentials"),
            "chat_credentials_scans",
            (
                "Discover these with `strix cloud chat credentials CHAT_ID --scan-ids SCAN_ID`; "
                "attach them with `strix cloud chat credentials set CHAT_ID --scan-ids SCAN_ID`."
            ),
        ),
    )
    for title, rows, section_view, section_hint in sections:
        console.print(f"[bold]{title}[/]")
        _print_table(
            console,
            rows,
            view=section_view,
            hint=section_hint,
            show_json_hint=False,
        )
    console.print("[dim]Use --json for the complete credential metadata.[/]")


def _integration_rows(data: Any) -> list[dict[str, Any]] | None:
    """Flatten the two integration collections into one compact human view."""
    rows: list[dict[str, Any]] = []
    found_collection = False
    for key in ("integrations", "merge_accounts"):
        collection = data.get(key)
        if not _is_list(collection):
            continue
        found_collection = True
        rows.extend(item for item in collection if _is_record(item))
    return _report_rows("integration", rows) if found_collection else None


def _print_table(
    console: Console,
    rows: list[dict[str, Any]],
    *,
    row_numbers: bool = False,
    omit_columns: frozenset[str] = frozenset(),
    hint: str | None = None,
    view: str | None = None,
    show_json_hint: bool = True,
) -> None:
    if not rows:
        console.print("[dim]No items.[/]")
        if hint:
            console.print(f"[dim]{escape(sanitize_terminal_text(hint))}[/]")
        return
    # Only shape and width cross this boundary. Rich keeps the cell values.
    shape = [
        [
            (
                key,
                value is not None and value not in ("", [], {}),
                not isinstance(value, dict | list),
                len(value) if isinstance(value, str) else 0,
            )
            for key, value in row.items()
        ]
        for row in rows
    ]
    plan = local_policy(
        "table", data={"view": view or "", "omit": sorted(omit_columns), "rows": shape}
    )
    columns = plan["columns"]
    if console.width < _NARROW_TABLE_WIDTH:
        _print_cards(console, rows, columns, plan["labels"], row_numbers=row_numbers)
    else:
        table = Table(show_lines=False)
        if row_numbers:
            table.add_column("#", justify="right", style="cyan", no_wrap=True)
        for column in columns:
            table.add_column(
                escape(plan["labels"][column]),
                no_wrap=column in plan["nowrap"],
            )
        for index, row in enumerate(rows, start=1):
            cells = [escape(_cell(row.get(column))) for column in columns]
            if row_numbers:
                cells.insert(0, str(index))
            table.add_row(*cells)
        console.print(table)
    _print_copyable_selectors(console, rows, plan)
    footer = f"{len(rows)} item(s)."
    if show_json_hint:
        footer += " Use --json for the full records."
    console.print(f"[dim]{footer}[/]")
    if hint:
        console.print(f"[dim]{escape(sanitize_terminal_text(hint))}[/]")


def _print_cards(
    console: Console,
    rows: list[dict[str, Any]],
    columns: list[str],
    labels: dict[str, str],
    *,
    row_numbers: bool,
) -> None:
    """Render list rows legibly when a terminal is too narrow for a table."""
    for index, row in enumerate(rows, start=1):
        parts = [
            f"[bold]{escape(labels[column])}:[/] {escape(_cell(row.get(column)))}"
            for column in columns
            if row.get(column) is not None
        ]
        prefix = f"[cyan]{index}.[/] " if row_numbers else "[cyan]•[/] "
        if not parts:
            console.print(prefix.rstrip())
            continue
        console.print(prefix + parts[0], soft_wrap=True)
        continuation = "   " if row_numbers else "  "
        for part in parts[1:]:
            console.print(continuation + part, soft_wrap=True)


def _print_copyable_selectors(
    console: Console, rows: list[dict[str, Any]], plan: dict[str, Any]
) -> None:
    if not plan["copies"]:
        return
    console.print("[dim]Copyable selectors:[/]")
    for index, column, label_key in plan["copies"]:
        row = rows[index]
        label = row[label_key] if label_key is not None else f"item {index + 1}"
        console.print(
            f"  {index + 1}. {sanitize_terminal_text(label)} ({plan['labels'][column]}): "
            f"{sanitize_terminal_text(row[column])}",
            markup=False,
            soft_wrap=True,
        )


def _print_detail(console: Console, data: dict[str, Any]) -> None:
    """Render one API record as a readable field/value view."""
    fields = [
        (key, not isinstance(value, dict | list))
        for key, value in data.items()
        if value is not None
    ]
    plan = local_policy("detail", fields=fields)
    table = Table(show_header=False, show_edge=False, box=None, padding=(0, 2))
    table.add_column("field", style="bold cyan", no_wrap=True)
    table.add_column("value", overflow="fold")
    lossless_fields: list[tuple[str, Any]] = []
    for key in plan["fields"]:
        value = data.get(key)
        if key in plan["lossless"]:
            lossless_fields.append((key, value))
            continue
        rendered = (
            _nested_summary(value)
            if _is_record(value) or _is_list(value)
            else _detail_cell(value, plan["limits"])
        )
        table.add_row(escape(plan["labels"][key]), escape(rendered))
    if table.row_count:
        console.print(table)
    for key, value in lossless_fields:
        console.print(f"{plan['labels'][key]}:", style="bold cyan", markup=False)
        console.print(_lossless_detail_value(value), markup=False, soft_wrap=True)
    if plan["omitted"]:
        console.print(f"[dim]{plan['omitted']} additional field(s) omitted from this view.[/]")
    console.print("[dim]Use --json for the lossless machine-readable record.[/]")


def _lossless_detail_value(value: Any) -> str:
    """Preserve structural newlines while making every other control byte visible."""
    return "\n".join(sanitize_terminal_text(line) for line in str(value).split("\n"))


def _nested_summary(value: dict[str, Any] | list[Any]) -> str:
    """Apply a native formatting plan to local values. No prose leaves the host."""
    values: list[Any] = []

    def fields(record: dict[str, Any]) -> list[tuple[str, int, bool]]:
        result = []
        for key, item in record.items():
            if item is not None and not isinstance(item, dict | list):
                result.append((key, len(values), bool(item)))
                values.append(item)
        return result

    shape: dict[str, Any] = {"size": len(value)}
    if isinstance(value, dict):
        shape.update(kind="object", fields=fields(value))
    elif any(isinstance(item, dict | list) for item in value):
        records = (item for item in value if _is_record(item))
        shape.update(
            kind="records", rows=[fields(row) for row in islice(records, _MAX_NESTED_PREVIEW)]
        )
    else:
        shape.update(kind="list")
        values = value
    parts = local_policy("preview", data=shape)
    return "".join(_cell(values[p]) if isinstance(p, int) else p for p in parts)


def _print_source_manifest(console: Console, data: dict[str, Any]) -> None:
    source = data.get("source")
    manifest = source if _is_record(source) else data
    files = manifest.get("files")
    summary = {key: value for key, value in manifest.items() if key != "files"}
    _print_detail(console, summary)
    if _is_list(files):
        console.print(f"\n[bold]Selected files ({len(files):,})[/]")
        for path in files:
            console.print(f"  {escape(sanitize_terminal_text(path))}", soft_wrap=True)


def _print_supply_chain_summary(console: Console, data: dict[str, Any]) -> None:
    """Render organization totals and one actionable row per repository."""
    totals = data.get("totals")
    console.print("[bold]Supply-chain totals[/]")
    _print_table(
        console,
        [dict(totals)] if _is_record(totals) else [],
        view="supply_chain_totals",
        show_json_hint=False,
    )

    console.print("[bold]Repositories[/]")
    _print_table(
        console,
        local_policy(
            "cloud_rows",
            view="repositories",
            records=data["repositories"] if _is_list(data.get("repositories")) else [],
        ),
        view="supply_chain_repositories",
        hint="Inspect one repository with `strix cloud repos supply-chain summary ID`.",
        show_json_hint=False,
    )
    console.print("[dim]Use --json for complete totals and repository records.[/]")


def _print_analytics(console: Console, data: dict[str, Any]) -> None:
    metrics = local_policy("metrics", data=data, limit=_MAX_DETAIL_FIELDS)
    table = Table(show_header=False, show_edge=False, box=None, padding=(0, 2))
    table.add_column("metric", style="bold cyan")
    table.add_column("value", overflow="fold")
    for path, raw in metrics["rows"]:
        label = " / ".join(path) or "value"
        value = _nested_summary(raw) if _is_list(raw) else _cell(raw)
        table.add_row(escape(label), escape(value))
    console.print(table)
    if metrics["total"] > _MAX_DETAIL_FIELDS:
        console.print(
            f"[dim]Showing {_MAX_DETAIL_FIELDS} of {metrics['total']} summary metrics. "
            "Use --json for all data.[/]"
        )
    else:
        console.print("[dim]Use --json for the complete analytics record.[/]")


def _print_scan_frequency(console: Console, data: Any, rows: list[dict[str, Any]] | None) -> None:
    if rows is None:
        if _is_record(data):
            _print_analytics(console, data)
        else:
            console.print_json(json.dumps(data, default=str))
        return
    series = local_policy("frequency", records=rows)
    selected = [rows[index] for index in series["indexes"]]
    _print_table(console, selected, view="GET /analytics/scan-frequency")
    if rows:
        qualifier = "non-zero" if series["active"] else "most recent"
        console.print(
            f"[dim]Showing {len(selected)} {qualifier} point(s) from {len(rows)} total. "
            "Use --json for the full series.[/]"
        )


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if _is_list(value) and all(not _is_record(item) and not _is_list(item) for item in value):
        text = ", ".join(str(item) for item in value)
    elif _is_record(value) or _is_list(value):
        text = f"{len(value)} item(s)"
    else:
        text = str(value)
    text = sanitize_terminal_text(text)
    if len(text) > _MAX_CELL_LENGTH:
        return text[: _MAX_CELL_LENGTH - 1] + "…"
    return text


def _detail_cell(value: Any, limits: dict[str, Any]) -> str:
    """Keep prose useful in a detail view while bounding hostile responses."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = _lossless_detail_value(value)
    if len(text) > limits["width"]:
        return f"{text[: limits['prefix']]}{limits['suffix']}"
    return text
