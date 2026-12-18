from ._common import set_scan_phase as set_scan_phase
from .events import posthog as posthog
from .events import scarf as scarf

def report_error(error_type: str, exc: BaseException | None = None) -> None: ...
