"""Output rendering for `strix cloud` commands."""

from __future__ import annotations

import json
import sys
from itertools import islice
from typing import TYPE_CHECKING, Any, TypeGuard

from rich.markup import escape
from rich.table import Table

from strix.interface.terminal_text import sanitize_terminal_text, terminal_markup
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from rich.console import Console


def _is_record(value: object) -> TypeGuard[dict[str, Any]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[Any]]:
    return isinstance(value, list)


def json_mode(*, flag: bool) -> bool:
    """JSON output is on when the flag is set or when stdout is not a terminal."""
    return flag or not sys.stdout.isatty()


def emit(  # noqa: PLR0912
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
        console.print(f"[bold yellow]Save this now:[/] {terminal_markup(warning)}")
    plan, rows = _presentation(data, view)
    match plan["render"]:
        case "frequency":
            _print_scan_frequency(console, rows or [], plan["activity"])
        case "sections":
            _print_sections(console, data, plan)
        case "manifest":
            _print_source_manifest(console, data)
        case "analytics":
            _print_analytics(console, data, plan["metric_depth"])
        case "envelope":
            record = dict(data[plan["detail"]])
            for key, value in plan["defaults"].items():
                if not record.get(key):
                    record[key] = value
            for key, label in plan["presence"].items():
                record[label] = bool(record.pop(key, None))
            _print_detail(console, record)
        case "table":
            records = rows or []
            if plan["special"] == "users":
                records = _account_rows(
                    records, data.get("auth_checks") if _is_record(data) else None
                )
            if plan["kind"]:
                records = _report_rows(plan, records)
            _print_table(
                console,
                records,
                row_numbers=row_numbers and not plan["guidance"],
                omit_columns=omit_columns.union(plan["omit"]),
                hint=_combine_hints(plan["guidance"], plan["hint"], hint, plan["pagination"]),
                view=view,
            )
        case "text":
            console.print(sanitize_terminal_text(data), markup=False)
        case "detail":
            _print_detail(console, data)
        case "json":
            console.print_json(json.dumps(data, default=str))
        case _:
            raise ValueError("Unknown display plan")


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
            return {"direct": slot(value), "string": isinstance(value, str)}
        fields = []
        children = []
        for name, child in value.items():
            if (
                view == "GET /integrations"
                and name in {"integrations", "merge_accounts"}
                and _is_list(child)
            ):
                fields.append((name, slot([row for row in child if _is_record(row)])))
                continue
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
        return {
            "object": True,
            "objects": [name for name, v in value.items() if _is_record(v)],
            "fields": fields,
            "children": children,
            "pages": pages,
        }

    plan = local_policy(
        "presentation", view=view or "", data=describe(data), meta=_hint_metadata(data, view)
    )
    if plan["merge"]:
        return plan, [row for index in plan["merge"] for row in slots[index]]
    index = plan["slot"]
    return plan, slots[index] if index is not None else None


def _records_at_key(data: Any, key: str) -> list[dict[str, Any]] | None:
    """Extract one deliberate collection even when an envelope has other lists."""
    value = data.get(key) if _is_record(data) else data
    if not _is_list(value) or not all(_is_record(item) for item in value):
        return None
    return list(value)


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
    meta: dict[str, Any] = {}
    for key in keys:
        value = data.get(key)
        if key in {"counts", "stats"} and _is_record(value):
            meta[key] = {k: n for k, n in value.items() if type(n) is int}
        elif isinstance(value, str | bool | int):
            meta[key] = value
    if view == "GET /knowledge/repos/{repo}/entries":
        profile = data.get("profile")
        if _is_record(profile):
            title = profile.get("title")
            meta["profile"] = title if isinstance(title, str) and title else "present"
        policies = data.get("policies")
        if _is_list(policies):
            meta["policies"] = len(policies)
    return meta


def _combine_hints(*hints: str | None) -> str | None:
    combined = " ".join(hint.strip() for hint in hints if hint and hint.strip())
    return combined or None


def _account_rows(records: list[dict[str, Any]], checks: Any) -> list[dict[str, Any]]:
    """Only anonymous references and presence flags cross the display pipe."""
    identities: dict[str, int] = {}
    values: list[str] = []

    def identity(key: object) -> int | None:
        return identities.setdefault(str(key), len(identities)) if key is not None else None

    def slot(value: object) -> int | None:
        if not isinstance(value, str) or not value.strip():
            return None
        values.append(value.strip())
        return len(values) - 1

    users = [
        {
            "id": identity(r.get("id")),
            "password": bool(r.get("has_password")),
            "totp": bool(r.get("has_totp_secret")),
            "method": r.get("mfa_method")
            if r.get("mfa_method") in ("email_otp", "magic_link", "totp")
            else None,
            "email": slot(r.get("mfa_email")),
        }
        for r in records
    ]
    pairs = (
        checks.items()
        if _is_record(checks)
        else (
            (c.get("test_user_id"), c)
            for c in (checks if _is_list(checks) else [])
            if _is_record(c)
        )
    )
    statuses = [
        {
            "id": identity(key),
            "status": slot(check.get("status")),
            "failure": slot(check.get("failure_code")),
        }
        for key, check in pairs
        if _is_record(check)
    ]
    patches = local_policy("account_rows", users=users, checks=statuses)
    return [
        row
        | {
            key: "".join(values[p] if isinstance(p, int) else p for p in parts)
            for key, parts in patch.items()
        }
        for row, patch in zip(records, patches, strict=True)
    ]


def _descriptor(value: Any, rule: str) -> object:
    if rule == "shape":
        size = len(value) if isinstance(value, dict | list | str) else len(str(value))
        return type(value).__name__, size
    if rule == "length":
        return len(value) if _is_list(value) else 0
    if rule == "present":
        return isinstance(value, str) and bool(value.strip())
    raise ValueError("Unknown display rule")


def _project(value: Any, schema: Any) -> Any:
    """Apply the native allowlist before serializing any report data."""
    if isinstance(schema, str):
        return _descriptor(value, schema) if value is not None else None
    if _is_record(schema) and _is_record(value):
        return {k: _project(value[k], rule) for k, rule in schema.items() if k in value}
    if _is_list(schema) and _is_list(value):
        return [_project(child, schema[0]) for child in value]
    if schema is True or (_is_record(schema) and isinstance(value, str) and "type" in schema):
        return value if isinstance(value, str | int | float | bool) else None
    return None


def _report_rows(plan: dict[str, Any], records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not records:
        return []
    projected = [_project(row, plan["projection"]) for row in records]
    patches = local_policy("cloud_rows", view=plan["kind"], records=projected)
    if plan.get("replace"):
        return list(patches)
    return [record | patch for record, patch in zip(records, patches, strict=True)]


def _print_sections(console: Console, data: dict[str, Any], plan: dict[str, Any]) -> None:
    groups = []
    for section in plan["sections"]:
        key = section["key"]
        if section.get("single"):
            groups.append([data[key]] if _is_record(data.get(key)) else [])
        else:
            groups.append(_records_at_key(data, key) or [])
    badges = None
    if plan["special"] == "credentials":
        flags = [
            (bool(row.get("has_password")), bool(row.get("has_totp_secret")))
            for rows in groups
            for row in rows
        ]
        badges = iter(local_policy("account_badges", rows=flags))
    for section, group in zip(plan["sections"], groups, strict=True):
        rows = group
        console.print(section["title"], style="bold", markup=False)
        if badges is not None:
            rows = [row | next(badges) for row in rows]
        if section.get("kind"):
            rows = _report_rows(section, rows)
        _print_table(
            console, rows, view=section["view"], hint=section.get("hint"), show_json_hint=False
        )
    console.print(plan["footer"], style="dim", markup=False)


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
            console.print(f"[dim]{terminal_markup(hint)}[/]")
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
        "table",
        data={
            "view": view or "",
            "omit": sorted(omit_columns),
            "rows": shape,
            "width": console.width,
            "numbered": row_numbers,
            "json_hint": show_json_hint,
        },
    )
    columns = plan["columns"]
    if plan["cards"]:
        _print_cards(console, rows, plan)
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
            cells = [escape(_cell(row.get(column), plan["cell"])) for column in columns]
            if row_numbers:
                cells.insert(0, str(index))
            table.add_row(*cells)
        console.print(table)
    _print_copyable_selectors(console, rows, plan)
    console.print(plan["footer"], markup=False, style="dim")
    if hint:
        console.print(f"[dim]{terminal_markup(hint)}[/]")


def _print_cards(
    console: Console,
    rows: list[dict[str, Any]],
    plan: dict[str, Any],
) -> None:
    for index, row in enumerate(rows, start=1):
        parts = [
            f"[bold]{escape(plan['labels'][column])}:[/] {escape(_cell(row[column], plan['cell']))}"
            for column in plan["columns"]
            if row.get(column) is not None
        ]
        prefix = f"[cyan]{index}.[/] " if plan["numbered"] else "[cyan]•[/] "
        if not parts:
            console.print(prefix.rstrip())
            continue
        console.print(prefix + parts[0], soft_wrap=True)
        for part in parts[1:]:
            console.print(plan["continuation"] + part, soft_wrap=True)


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
    nested = _previews([data[k] for k in plan["nested"]], plan["limits"])
    summaries = dict(zip(plan["nested"], nested, strict=True))
    for key in plan["inline"]:
        rendered = summaries[key] if key in summaries else _detail_cell(data[key], plan["limits"])
        table.add_row(escape(plan["labels"][key]), escape(rendered))
    if table.row_count:
        console.print(table)
    for key in plan["lossless"]:
        console.print(f"{plan['labels'][key]}:", style="bold cyan", markup=False)
        console.print(_lossless_detail_value(data[key]), markup=False, soft_wrap=True)
    for line in plan["footer"]:
        console.print(line, style="dim", markup=False)


def _lossless_detail_value(value: Any) -> str:
    """Preserve structural newlines while making every other control byte visible."""
    return "\n".join(sanitize_terminal_text(line) for line in str(value).split("\n"))


def _parts(parts: list[int | str], values: list[Any], width: int) -> str:
    return "".join(_cell(values[p], width) if isinstance(p, int) else p for p in parts)


def _previews(items: list[Any], limits: dict[str, Any]) -> list[str]:
    """Batch only the shapes of visible nested fields. Values stay in this process."""
    if not items:
        return []
    batches = [_shape(item, limits["preview"]) for item in items]
    plans = local_policy("previews", data=[shape for shape, _ in batches])
    return [
        _parts(parts, values, limits["cell"])
        for parts, (_, values) in zip(plans, batches, strict=True)
    ]


def _shape(value: dict[str, Any] | list[Any], preview: int) -> tuple[dict[str, Any], list[Any]]:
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
        shape.update(kind="records", rows=[fields(row) for row in islice(records, preview)])
    else:
        shape.update(kind="list")
        values = value
    return shape, values


def _print_source_manifest(console: Console, data: dict[str, Any]) -> None:
    source = data.get("source")
    manifest = source if _is_record(source) else data
    files = manifest.get("files")
    summary = {key: value for key, value in manifest.items() if key != "files"}
    _print_detail(console, summary)
    if _is_list(files):
        console.print(f"\n[bold]Selected files ({len(files):,})[/]")
        for path in files:
            console.print(f"  {terminal_markup(path)}", soft_wrap=True)


def _print_analytics(console: Console, data: dict[str, Any], max_depth: int) -> None:
    values: list[Any] = []

    def describe(item: Any, depth: int = 0) -> dict[str, Any]:
        if _is_record(item):
            if depth == max_depth:
                return {"items": len(item)}
            return {"group": [(name, describe(child, depth + 1)) for name, child in item.items()]}
        index = len(values)
        if _is_list(item):
            if any(isinstance(child, dict | list) for child in item):
                return {"points": len(item)}
            values.append(item)
            return {"list": {"slot": index, "size": len(item)}}
        values.append(item)
        return {"scalar": index}

    metrics = local_policy("metrics", data=describe(data))
    table = Table(show_header=False, show_edge=False, box=None, padding=(0, 2))
    table.add_column("metric", style="bold cyan")
    table.add_column("value", overflow="fold")
    for label, source, parts in metrics["rows"]:
        slots = values if source is None else values[source]
        table.add_row(escape(label), escape(_parts(parts, slots, metrics["cell"])))
    console.print(table)
    console.print(metrics["footer"], markup=False, style="dim")


def _print_scan_frequency(console: Console, rows: list[dict[str, Any]], keys: list[str]) -> None:
    # Keep both the exact counts and the dates in the host.
    active = [
        any(
            isinstance(n := row.get(key), int | float) and not isinstance(n, bool) and n > 0
            for key in keys
        )
        for row in rows
    ]
    series = local_policy("frequency", active=active)
    selected = [rows[index] for index in series["indexes"]]
    _print_table(console, selected, view="GET /analytics/scan-frequency")
    if series["footer"]:
        console.print(series["footer"], markup=False, style="dim")


def _cell(value: Any, width: int) -> str:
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
    if len(text) > width:
        return text[: width - 1] + "…"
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
