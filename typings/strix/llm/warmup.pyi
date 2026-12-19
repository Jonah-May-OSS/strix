import logging
import threading

WARMUP_MODULES: tuple[str, ...]
logger: logging.Logger
_thread: threading.Thread | None

def _warm(modules: tuple[str, ...]) -> None: ...
def start_import_warmup(modules: tuple[str, ...] = ...) -> threading.Thread: ...
def wait_for_import_warmup() -> None: ...
