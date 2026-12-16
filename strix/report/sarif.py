"""Compatibility entry points for the native SARIF serializer."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from strix.interface.viewer.native import run_native
from strix.report.writer import atomic_write_text, reporter_path


if TYPE_CHECKING:
    from pathlib import Path


def _serialize(
    reports: list[dict[str, Any]],
    tool_version: str | None,
    repository_context: dict[str, Any] | None,
    coverage: dict[str, Any] | None,
) -> bytes:
    request = {
        "reports": reports,
        "tool_version": tool_version,
        "repository_context": repository_context,
        "coverage": coverage,
    }
    payload = json.dumps(request, ensure_ascii=False, allow_nan=False, default=str).encode("utf-8")
    return run_native([reporter_path(), "format-sarif"], payload)


def build_sarif_report(
    vulnerability_reports: list[dict[str, Any]],
    *,
    tool_version: str | None = None,
    repository_context: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return dict(
        json.loads(_serialize(vulnerability_reports, tool_version, repository_context, coverage))
    )


def build_sarif_document(
    reports: list[dict[str, Any]],
    *,
    tool_version: str | None = None,
    repository_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return build_sarif_report(
        reports, tool_version=tool_version, repository_context=repository_context
    )


def write_sarif_report(
    output_path: Path,
    vulnerability_reports: list[dict[str, Any]],
    *,
    tool_version: str | None = None,
    repository_context: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
) -> None:
    body = _serialize(vulnerability_reports, tool_version, repository_context, coverage)
    atomic_write_text(output_path, body.decode("utf-8"))


def write_sarif(
    run_dir: Path,
    reports: list[dict[str, Any]],
    *,
    tool_version: str | None = None,
    repository_context: dict[str, Any] | None = None,
    coverage: dict[str, Any] | None = None,
    filename: str = "findings.sarif",
) -> Path:
    output = run_dir / filename
    write_sarif_report(
        output,
        reports,
        tool_version=tool_version,
        repository_context=repository_context,
        coverage=coverage,
    )
    return output
