"""Local-source approval, upload, and scan-launch lifecycle."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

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
_source_cleanup_error = cloud_policy._source_cleanup_error
_interrupted_source_upload_error = cloud_policy._interrupted_source_upload_error
_retained_source_upload_error = cloud_policy._retained_source_upload_error


@dataclass
class LocalSourceScan:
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

    def mark_launch_started(self) -> None:
        """Record that the scan-creation request may have reached the platform."""
        self._launch_started = self.upload_id is not None

    def handle_request_failure(self, error: BaseException, *, token: str | None) -> None:
        """Clean or retain a staged upload according to request ambiguity."""
        if self.upload_id is None:
            return
        if self._launch_started:
            if isinstance(error, KeyboardInterrupt):
                raise _interrupted_source_upload_error(
                    self.upload_id, self.idempotency_key
                ) from None
            if isinstance(error, Exception):
                raise _retained_source_upload_error(
                    self.upload_id, error, self.idempotency_key
                ) from error
            return
        try:
            _delete_upload(self.upload_id, token=token)
        except (http.CloudError, KeyboardInterrupt) as cleanup_error:
            if isinstance(error, Exception):
                raise _source_cleanup_error(self.upload_id, error, cleanup_error) from error
            interrupted = http.CloudError("source upload interrupted.", exit_code=130)
            raise _source_cleanup_error(self.upload_id, interrupted, cleanup_error) from None

    def handle_response_failure(
        self,
        error: BaseException,
        *,
        definitive: bool,
        token: str | None,
    ) -> None:
        """Clean a rejected upload or retain one whose scan result is ambiguous."""
        if self.upload_id is None:
            return
        if definitive:
            try:
                _delete_upload(self.upload_id, token=token)
            except (http.CloudError, KeyboardInterrupt) as cleanup_error:
                if isinstance(error, Exception):
                    raise _source_cleanup_error(self.upload_id, error, cleanup_error) from error
                interrupted = http.CloudError("source upload interrupted.", exit_code=130)
                raise _source_cleanup_error(self.upload_id, interrupted, cleanup_error) from None
            return
        if isinstance(error, Exception):
            raise _retained_source_upload_error(
                self.upload_id, error, self.idempotency_key
            ) from error

    def wrap_result(self, result: Any, args: argparse.Namespace) -> Any:
        """Attach the approved source manifest to a successful scan response."""
        if self.bundle is None:
            return result
        return {
            "source": self.bundle.summary(show_files=getattr(args, "show_files", False)),
            "upload_id": self.upload_id,
            "scan": result,
        }

    def close(self) -> None:
        """Remove the private temporary bundle, if one was built."""
        if self.bundle is not None:
            remove_bundle(self.bundle)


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
            try:
                _delete_upload(upload_id, token=token)
            except (http.CloudError, KeyboardInterrupt) as cleanup_error:
                raise _source_cleanup_error(upload_id, error, cleanup_error) from error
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
        try:
            _delete_upload(cast("str", upload_id), token=token)
        except (http.CloudError, KeyboardInterrupt) as cleanup_error:
            if isinstance(error, Exception):
                raise _source_cleanup_error(cast("str", upload_id), error, cleanup_error) from error
            interrupted = http.CloudError("source upload interrupted.", exit_code=130)
            raise _source_cleanup_error(
                cast("str", upload_id), interrupted, cleanup_error
            ) from None
        raise
    return cast("str", upload_id)


def _validate_completed_upload(completed: Any, *, expected_id: str) -> None:
    fields = cast("dict[str, Any]", completed) if isinstance(completed, dict) else {}
    if fields.get("id") != expected_id:
        raise http.CloudError("the platform returned an invalid source upload completion response.")


def _delete_upload(upload_id: str, *, token: str | None) -> None:
    response = http.request("DELETE", f"/uploads/{quote(upload_id, safe='')}", token=token)
    if response.status_code == 404 or 200 <= response.status_code < 300:
        return
    http.check(response)
