"""Report/finding helpers."""

from importlib import import_module
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from strix.report.dedupe import check_duplicate
    from strix.report.state import ReportState, get_global_report_state, set_global_report_state

__all__ = [
    "ReportState",
    "check_duplicate",
    "get_global_report_state",
    "set_global_report_state",
]


def __getattr__(name: str) -> Any:
    # check_duplicate pulls in the agents SDK import graph, so it resolves
    # lazily: importing this package must stay lightweight and never enter
    # that graph (the import warm-up thread may be walking it concurrently).
    if name in {"ReportState", "get_global_report_state", "set_global_report_state"}:
        return getattr(import_module("strix.report.state"), name)
    if name == "check_duplicate":
        return import_module("strix.report.dedupe").check_duplicate
    raise AttributeError(name)
