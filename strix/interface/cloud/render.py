"""Output rendering for `strix cloud` commands."""

from __future__ import annotations

import json
import re
import sys
from functools import lru_cache
from typing import TYPE_CHECKING, Any, TypeGuard

from rich.markup import escape
from rich.table import Table

from strix.interface.terminal_text import sanitize_terminal_text
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from rich.console import Console


_MAX_CELL_LENGTH = 60
_MAX_DETAIL_CELL_LENGTH = 2000
_MAX_DETAIL_FIELDS = 36
_MAX_NESTED_PREVIEW = 5
_NARROW_TABLE_WIDTH = 120
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


@lru_cache(maxsize=128)
def _view_schema(view: str | None) -> dict[str, str | None]:
    return dict(local_policy("view_schema", view=view or ""))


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
    hint = _combine_hints(hint, _pagination_hint(data))
    if view == "source_manifest" and _is_record(data):
        _print_source_manifest(console, data)
        return
    if view == "GET /analytics/scan-frequency":
        _print_scan_frequency(console, data)
        return
    if view in {"GET /analytics/overview", "GET /analytics/stats"} and _is_record(data):
        _print_analytics(console, data)
        return
    if view == "GET /supply-chain/summary" and _is_record(data):
        _print_supply_chain_summary(console, data)
        return
    if view == "GET /chat/{chatId}/credentials" and _is_record(data):
        _print_chat_credentials(console, data)
        return
    detail_key = _view_schema(view)["detail"]
    if detail_key and _is_record(data):
        detail = data.get(detail_key)
        if _is_record(detail):
            _print_detail(console, _detail_envelope_record(detail, view))
            return
    if view in {
        "GET /integrations",
        "GET /tokens",
        "GET /scans",
        "GET /vulnerabilities",
        "GET /pr-reviews",
    }:
        kind = _view_schema(view)["kind"]
        rows = _report_rows(kind, data) if kind else _integration_rows(data)
        if rows is not None:
            guidance = {
                "GET /scans": "Inspect one scan with `strix cloud scans get ID`.",
                "GET /vulnerabilities": "Inspect one finding with `strix cloud vulns get ID`.",
                "GET /pr-reviews": "Use `strix cloud pr-reviews get ID` for one review.",
            }.get(view)
            _print_table(
                console,
                rows,
                row_numbers=row_numbers if guidance is None else False,
                omit_columns=omit_columns | frozenset({"scan_id"})
                if view == "GET /vulnerabilities"
                else omit_columns,
                hint=_combine_hints(
                    guidance, _view_hint(data, view) if kind == "review" else None, hint
                ),
                view=view,
            )
            return
    view_rows = _rows_for_view(data, view)
    if view_rows is not None:
        _print_table(
            console,
            view_rows,
            row_numbers=row_numbers,
            omit_columns=omit_columns,
            hint=_combine_hints(_view_hint(data, view), hint),
            view=view,
        )
        return
    rows = _list_of_dicts(data)
    if rows is not None:
        _print_table(
            console,
            rows,
            row_numbers=row_numbers,
            omit_columns=omit_columns,
            hint=hint,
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


def _list_of_dicts(data: Any) -> list[dict[str, Any]] | None:
    """Extract a record list from a raw list or a common paginated envelope."""
    if _is_record(data):
        # Some endpoints wrap the actual envelope in a top-level ``data`` or
        # ``result`` object. Only recurse through an object wrapper; a list in
        # ``data`` is handled with the other named envelope keys below.
        for wrapper in ("data", "result"):
            nested = data.get(wrapper)
            if _is_record(nested):
                nested_rows = _list_of_dicts(nested)
                if nested_rows is not None:
                    return nested_rows
        keys = [(k, _is_list(v) and all(_is_record(item) for item in v)) for k, v in data.items()]
        key = local_policy("envelope", keys=keys)
        if key is not None:
            data = data[key]
    if not _is_list(data):
        return None
    if not data:
        return []
    records = [item for item in data if _is_record(item)]
    if len(records) != len(data):
        return None
    return records


def _records_at_key(data: Any, key: str) -> list[dict[str, Any]] | None:
    """Extract one deliberate collection even when an envelope has other lists."""
    if _is_list(data):
        return _list_of_dicts(data)
    if not _is_record(data):
        return None
    value = data.get(key)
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


def _rows_for_view(data: Any, view: str | None) -> list[dict[str, Any]] | None:
    """Shape non-standard list envelopes into compact, actionable rows."""
    if view == "GET /domains/{domainId}/test-users":
        return _test_user_rows(data)
    key = _view_schema(view)["list"]
    if key is None:
        return None
    records = _records_at_key(data, key)
    if records is None:
        return None
    report_kind = _view_schema(view)["kind"]
    return _report_rows(report_kind, records) if report_kind else records


def _view_hint(data: Any, view: str | None) -> str | None:
    if not view:
        return None
    # Never forward trace records or an entire response to format a footer.
    source = data if _is_record(data) else {}
    keys = (
        "scan_id",
        "has_more",
        "cursor",
        "note",
        "total",
        "completed",
        "running",
        "counts",
        "stats",
        "address",
    )
    meta = {k: source[k] for k in keys if k in source}
    profile = source.get("profile")
    if _is_record(profile):
        meta["profile"] = profile.get("title") or "present"
    policies = source.get("policies")
    if _is_list(policies):
        meta["policies"] = len(policies)
    result = local_policy("hint", view=view, meta=meta)
    return result if isinstance(result, str) else None


def _combine_hints(*hints: str | None) -> str | None:
    combined = " ".join(hint.strip() for hint in hints if hint and hint.strip())
    return combined or None


def _pagination_hint(data: Any) -> str | None:
    """Explain how to continue a paginated human list without hiding API metadata."""
    if not _is_record(data):
        return None
    candidates = [data.get(key) for key in ("meta", "pagination")]
    for pagination in candidates:
        if not _is_record(pagination):
            continue
        message = local_policy("pagination", meta=pagination)
        if isinstance(message, str) and message:
            return message
    for wrapper in ("data", "result"):
        nested = data.get(wrapper)
        if _is_record(nested):
            hint = _pagination_hint(nested)
            if hint:
                return hint
    return None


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


def _report_rows(kind: str, data: Any) -> list[dict[str, Any]] | None:
    records = _list_of_dicts(data)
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
    if not _is_record(data):
        return _list_of_dicts(data)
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
        _print_cards(console, rows, columns, row_numbers=row_numbers)
        _print_copyable_selectors(console, rows, plan)
        footer = f"{len(rows)} item(s)."
        if show_json_hint:
            footer += " Use --json for the full records."
        console.print(f"[dim]{footer}[/]")
        if hint:
            console.print(f"[dim]{escape(sanitize_terminal_text(hint))}[/]")
        return
    table = Table(show_lines=False)
    if row_numbers:
        table.add_column("#", justify="right", style="cyan", no_wrap=True)
    for column in columns:
        table.add_column(
            escape(_human_label(column)),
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
    *,
    row_numbers: bool,
) -> None:
    """Render list rows legibly when a terminal is too narrow for a table."""
    for index, row in enumerate(rows, start=1):
        parts = [
            f"[bold]{escape(_human_label(column))}:[/] {escape(_cell(row.get(column)))}"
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
    selector_columns = plan["selectors"]
    selectors = [
        (index, row, column, str(row[column]))
        for index, row in enumerate(rows, start=1)
        for column in selector_columns
        if row.get(column) is not None and len(str(row[column])) > plan["max_selector"]
    ]
    if not selectors:
        return
    console.print("[dim]Copyable selectors:[/]")
    for index, row, column, value in selectors:
        label = next(
            (
                str(row[key])
                for key in ("title", "name", "label", "domain", "full_name")
                if row.get(key)
            ),
            f"item {index}",
        )
        console.print(
            f"  {index}. {sanitize_terminal_text(label)} ({_human_label(column)}): "
            f"{sanitize_terminal_text(value)}",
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
            _nested_summary(value) if _is_record(value) or _is_list(value) else _detail_cell(value)
        )
        table.add_row(escape(_human_label(key)), escape(rendered))
    if table.row_count:
        console.print(table)
    for key, value in lossless_fields:
        console.print(f"{_human_label(key)}:", style="bold cyan", markup=False)
        console.print(_lossless_detail_value(value), markup=False, soft_wrap=True)
    if plan["omitted"]:
        console.print(f"[dim]{plan['omitted']} additional field(s) omitted from this view.[/]")
    console.print("[dim]Use --json for the lossless machine-readable record.[/]")


def _lossless_detail_value(value: Any) -> str:
    """Preserve structural newlines while making every other control byte visible."""
    return "\n".join(sanitize_terminal_text(line) for line in str(value).split("\n"))


def _nested_summary(value: dict[str, Any] | list[Any]) -> str:
    """Bound nested records so one detail response cannot flood a terminal."""
    if _is_record(value):
        scalar_items = [
            (nested_key, nested_value)
            for nested_key, nested_value in value.items()
            if not isinstance(nested_value, dict | list) and nested_value is not None
        ]
        lines = [
            f"{_human_label(str(nested_key))}: {_cell(nested_value)}"
            for nested_key, nested_value in scalar_items[:_MAX_NESTED_PREVIEW]
        ]
        omitted = len(value) - len(lines)
        if omitted > 0:
            lines.append(f"… {omitted} more field(s)")
        return "\n".join(lines) if lines else f"{len(value)} nested field(s)"
    if not _is_list(value):
        return "none"
    if not value:
        return "none"
    if all(not isinstance(item, dict | list) for item in value):
        preview = ", ".join(_cell(item) for item in value[:12])
        if len(value) > 12:
            preview += f", … {len(value) - 12} more"
        return preview
    records = [item for item in value if _is_record(item)]
    lines = [f"{len(value)} item(s)"]
    for record in records[:_MAX_NESTED_PREVIEW]:
        label = record.get("title") or record.get("name") or record.get("message")
        severity = record.get("severity")
        status = record.get("status") or record.get("state")
        prefix = " / ".join(_cell(part) for part in (severity, status) if part)
        summary = _cell(label or record.get("id") or "")
        if not summary:
            scalar_items = [
                (key, item)
                for key, item in record.items()
                if not isinstance(item, dict | list) and item is not None
            ]
            summary = (
                ", ".join(
                    f"{_human_label(str(key))}: {_cell(item)}"
                    for key, item in scalar_items[:_MAX_NESTED_PREVIEW]
                )
                or "record"
            )
        lines.append(f"- {prefix + ': ' if prefix else ''}{summary}")
    if len(value) > len(records[:_MAX_NESTED_PREVIEW]):
        lines.append(f"… {len(value) - len(records[:_MAX_NESTED_PREVIEW])} more; use --json")
    return "\n".join(lines)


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
        label = " / ".join(_human_label(part) for part in path) or "value"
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


def _print_scan_frequency(console: Console, data: Any) -> None:
    rows = _find_record_series(data)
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


def _find_record_series(data: Any) -> list[dict[str, Any]] | None:
    direct = _list_of_dicts(data)
    if direct is not None:
        return direct
    if _is_record(data):
        candidates = [
            series for value in data.values() if (series := _find_record_series(value)) is not None
        ]
        if candidates:
            return max(candidates, key=len)
    return None


def _human_label(column: str) -> str:
    column = sanitize_terminal_text(column)
    if column == "secret_prefix":
        return "prefix"
    labels = {
        "repository_full_name": "repo",
        "pr_number": "PR",
        "pr_title": "title",
        "head_branch": "head",
        "base_branch": "base",
        "findings_count": "findings",
        "open_findings_count": "open",
        "display_number": "finding",
        "created_at": "created",
        "updated_at": "updated",
        "expires_at": "expires",
        "last_used_at": "last used",
    }
    return labels.get(column, _CAMEL_BOUNDARY.sub(" ", column).replace("_", " ").lower())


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


def _detail_cell(value: Any) -> str:
    """Keep prose useful in a detail view while bounding hostile responses."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = "\n".join(sanitize_terminal_text(line) for line in str(value).split("\n"))
    if len(text) > _MAX_DETAIL_CELL_LENGTH:
        suffix = "… [truncated; use --json]"
        return text[: _MAX_DETAIL_CELL_LENGTH - len(suffix)] + suffix
    return text
