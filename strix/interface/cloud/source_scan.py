"""Local-source approval, upload, and scan-launch lifecycle."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

import strix.interface.cloud.http as http  # noqa: PLR0402
from strix.interface import cloud_policy
from strix.interface.cloud.render import emit
from strix.interface.cloud.source_upload import (  # noqa: F401 - native archive review
    prepare_source,
    remove_bundle,
)


if TYPE_CHECKING:
    import argparse

    from rich.console import Console

    from strix.interface.cloud.source_upload import SourceBundle


prepare_scan_source = cloud_policy.prepare_scan_source
_validate_source_digest_approval = cloud_policy._validate_source_digest_approval
_validate_completed_upload = cloud_policy._validate_completed_upload
_delete_upload = cloud_policy._delete_upload


@dataclass
class LocalSourceScan(cloud_policy.UploadCleanup):
    """Own one local bundle and its staged upload through a scan launch."""

    bundle: SourceBundle | None = None
    upload_id: str | None = None
    idempotency_key: str | None = None
    _launch_started: bool = False

    def prepare_and_attach(
        self,
        console: Console,
        args: argparse.Namespace,
        body: dict[str, Any],
        *,
        as_json: bool,
        token: str | None,
    ) -> bool:
        """Prepare source, emit a dry run, or upload and attach it to ``body``.

        Returns ``True`` when a dry run was emitted and request execution should stop.
        """
        self.bundle = prepare_scan_source(console, args, as_json=as_json)
        if self.bundle is None:
            return False
        if getattr(args, "dry_run", False):
            emit(
                console,
                {"source": self.bundle.summary(show_files=getattr(args, "show_files", False))},
                as_json=as_json,
                view="source_manifest",
            )
            return True
        self.upload_id = _upload_scan_source(self.bundle, token=token)
        existing = body.get("upload_ids")
        body["upload_ids"] = [
            *(existing if isinstance(existing, list) else []),
            self.upload_id,
        ]
        return False


def _upload_scan_source(bundle: SourceBundle, *, token: str | None) -> str:
    file_name = f"strix-source-{bundle.archive_sha256[:12]}.zip"
    requested = http.check(
        http.request(
            "POST",
            "/uploads/request",
            token=token,
            body={
                "file_name": file_name,
                "file_size": bundle.archive_bytes,
                "category": "repository",
            },
        )
    )
    if not isinstance(requested, dict):
        raise http.CloudError("the platform returned an invalid source upload response.")
    fields = cast("dict[str, Any]", requested)
    upload_id = fields.get("upload_id")
    signed_url = fields.get("signed_url")
    upload_token = fields.get("token")
    if not all(isinstance(value, str) and value for value in (upload_id, signed_url, upload_token)):
        error = http.CloudError("the platform did not return complete source upload credentials.")
        if isinstance(upload_id, str) and upload_id:
            cloud_policy.discard_upload(upload_id, error, token=token)
        raise error
    try:
        http.upload_file(cast("str", signed_url), cast("str", upload_token), bundle.archive_path)
        completed = http.check(
            http.request(
                "POST",
                "/uploads/complete",
                token=token,
                body={"upload_id": upload_id},
            )
        )
        _validate_completed_upload(completed, expected_id=cast("str", upload_id))
    except BaseException as error:
        cloud_policy.discard_upload(cast("str", upload_id), error, token=token)
        raise
    return cast("str", upload_id)
