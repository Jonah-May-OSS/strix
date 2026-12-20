from argparse import Namespace
from typing import Any

from rich.console import Console

from strix.interface.cloud.source_upload import SourceBundle
from strix.interface.cloud_policy import UploadRecord
from strix.interface.cloud_policy import prepare_scan_source as prepare_scan_source

class LocalSourceScan(UploadRecord):
    def prepare_and_attach(
        self,
        console: Console,
        args: Namespace,
        body: dict[str, Any],
        *,
        as_json: bool,
        token: str | None,
    ) -> bool: ...

def _upload_scan_source(bundle: SourceBundle, *, token: str | None) -> str: ...
