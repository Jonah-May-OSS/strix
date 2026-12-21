from argparse import Namespace

from strix.interface.display import (
    _positive_budget as _positive_budget,
)
from strix.interface.display import (
    _positive_int as _positive_int,
)
from strix.interface.display import (
    get_version as get_version,
)
from strix.interface.display import (
    parse_skill_names as parse_skill_names,
)
from strix.interface.display import (
    resume_run_list_message as resume_run_list_message,
)
from strix.interface.display import (
    terminal_attached as terminal_attached,
)

FAIL_ON_SEVERITIES: tuple[str, ...]

class ResumeError(ValueError): ...

def parse_arguments() -> Namespace: ...
def load_resume_state(args: Namespace) -> None: ...
