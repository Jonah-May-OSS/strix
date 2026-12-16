"""Bridge application records to the Rust artifact writer."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from strix.core.paths import run_record_path
from strix.interface.viewer.native import executable, run_native


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: object) -> str:
    """Return ``value`` as a CSV cell a spreadsheet will not treat as a formula.

    Excel, LibreOffice and Sheets evaluate a cell whose first character is one of
    ``= + - @``, tab or carriage return. The :mod:`csv` module quotes CSV syntax
    but has no notion of formula triggers, so such a value reaches the cell intact
    and is executed on open (CWE-1236). Vulnerability titles quote text from the
    scanned target, which is exactly the attacker-influenced input this guards
    against.

    Prefixing with an apostrophe is the standard mitigation (OWASP): the rest of
    the cell is kept as literal text instead of being evaluated. Excel shows the
    apostrophe when it opens a ``.csv`` directly, which is cosmetic — the point is
    that nothing runs.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    atomic_write_text(
        run_record_path(run_dir),
        json.dumps(run_record, ensure_ascii=False, indent=2, default=str),
    )


def reporter_path() -> str:
    binary = executable("strix-report", "STRIX_REPORT_BIN")
    if binary is None:
        raise FileNotFoundError("Install strix-report or configure STRIX_REPORT_BIN")
    return str(binary)


def format_record(operation: str, data: dict[str, Any]) -> str:
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False, default=str).encode("utf-8")
    return run_native([reporter_path(), operation], payload).decode("utf-8")


def write_executive_report(run_dir: Path, final_scan_result: str) -> None:
    body = run_native([reporter_path(), "format-executive"], final_scan_result.encode("utf-8"))
    atomic_write_text(run_dir / "penetration_test_report.md", body.decode("utf-8"))


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    """Publish validated output only after the whole batch renders successfully."""
    binary = reporter_path()
    payload = (
        json.dumps(sorted(saved_vuln_ids))
        + "\n"
        + json.dumps(vulnerability_reports, ensure_ascii=False, default=str, allow_nan=False)
    )
    run_dir.mkdir(parents=True, exist_ok=True)
    destination = run_dir / "vulnerabilities"
    with tempfile.TemporaryDirectory(dir=run_dir) as scratch:
        staged = Path(scratch).absolute() / "artifacts"
        run_native([binary, "stage-findings", str(staged)], payload.encode("utf-8"))
        destination.mkdir(exist_ok=True)
        if destination.is_symlink() or destination.resolve().parent != run_dir.resolve():
            raise ValueError("Invalid findings directory")
        published = set()
        for path in (staged / "vulnerabilities").iterdir():
            path.replace(destination / path.name)
            published.add(path.stem)
        for name in ("vulnerabilities.csv", "vulnerabilities.json"):
            (staged / name).replace(run_dir / name)
        saved_vuln_ids.update(published)
        return len(published)


def atomic_write_text(path: Path, payload: str) -> None:
    """Write *payload* to *path* via a sibling temp file and an atomic rename.

    ``newline=""`` disables newline translation so *payload* lands byte-for-byte:
    the CSV index carries its own ``\\r\\n`` terminators, which text mode would turn
    into ``\\r\\r\\n`` on Windows.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tmp_path = Path(tmp.name)
    tmp_path.replace(path)
