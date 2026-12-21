from http.server import BaseHTTPRequestHandler

from strix.interface.viewer import (
    _open_browser as _open_browser,
)
from strix.interface.viewer import (
    _ReportHandler as _ReportHandler,
)
from strix.interface.viewer import (
    _ViewerState as _ViewerState,
)
from strix.interface.viewer import (
    authorized_url as authorized_url,
)
from strix.interface.viewer import (
    bundle_is_built as bundle_is_built,
)
from strix.interface.viewer import (
    serve as serve,
)

def _make_handler(state: _ViewerState) -> type[BaseHTTPRequestHandler]: ...
