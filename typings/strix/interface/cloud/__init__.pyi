from strix.interface.cloud.spec import (
    DEFAULT_VERBS as DEFAULT_VERBS,
)
from strix.interface.cloud.spec import (
    GROUP_HELP as GROUP_HELP,
)
from strix.interface.cloud.spec import (
    SPEC as SPEC,
)

def run_cloud(argv: list[str]) -> int: ...
def _run_cloud(argv: list[str]) -> int: ...
def _is_help_request(argv: list[str]) -> bool: ...
