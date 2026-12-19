"""Privacy-conscious local source packaging for managed scans."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess  # nosec B404
import tempfile
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import strix.interface.cloud.http as http  # noqa: PLR0402
from strix.interface import cloud_policy
from strix.interface.cloud_policy import _check_file_identity, _selection_stat


if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import Protocol

    class _ScandirIterator(Iterator[os.DirEntry[str]], Protocol):
        def close(self) -> None: ...


MAX_FILES = 20_000
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_TOTAL_BYTES = 250 * 1024 * 1024
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_CANDIDATE_PATHS = 200_000
MAX_IGNORE_BYTES = 64 * 1024
MAX_IGNORE_PATTERNS = 1_000
MAX_IGNORE_PATTERN_CHARS = 1_024

_has_archive_magic = cloud_policy._has_archive_magic
_exclusion_reason = cloud_policy._exclusion_reason
_pruned_directory_reason = cloud_policy._pruned_directory_reason
_git_relative_path = cloud_policy._git_relative_path
_check_candidate_limit = cloud_policy._check_candidate_limit
_validate_patterns = cloud_policy._validate_patterns
_read_ignore_file = cloud_policy._read_ignore_file
_load_ignore_patterns = cloud_policy._load_ignore_patterns
_archive_too_large_error = cloud_policy._archive_too_large_error


@dataclass(frozen=True)
class SelectedFile:
    path: Path
    archive_name: str
    size: int
    device: int
    inode: int
    mtime_ns: int
    ctime_ns: int


@dataclass(frozen=True)
class SourceManifest:
    source: Path
    files: tuple[SelectedFile, ...]
    excluded: Counter[str]
    include_hidden: bool
    include_sensitive: bool
    include_archives: bool

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)

    def as_dict(
        self,
        *,
        show_files: bool,
        archive_bytes: int | None = None,
        archive_sha256: str | None = None,
    ) -> dict[str, object]:
        return cloud_policy._manifest_summary(
            self,
            show_files=show_files,
            archive_bytes=archive_bytes,
            archive_sha256=archive_sha256,
        )


@dataclass(frozen=True)
class SourceBundle:
    manifest: SourceManifest
    archive_path: Path
    archive_bytes: int
    archive_sha256: str

    def summary(self, *, show_files: bool) -> dict[str, object]:
        return self.manifest.as_dict(
            show_files=show_files,
            archive_bytes=self.archive_bytes,
            archive_sha256=self.archive_sha256,
        )


def prepare_source(
    value: str,
    *,
    include_hidden: bool,
    include_sensitive: bool,
    include_archives: bool,
    exclude: list[str],
) -> SourceBundle:
    """Select safe source files and build a bounded temporary ZIP archive."""
    source = Path(value).expanduser().resolve()
    if not source.is_dir():
        if source.is_file() and (
            cloud_policy._archive_name(source.name) or _has_archive_magic(source)
        ):
            raise http.CloudError(
                f"--source must be a directory, not an archive: {source}",
                next_step=(
                    "Extract the archive and pass the directory to --source. Strix packs the "
                    "directory and excludes dependencies, build output, and secret-like files. "
                    "Add --dry-run --show-files to review the selection first."
                ),
            )
        raise http.CloudError(f"--source must be a directory: {source}")
    manifest = select_source(
        source,
        include_hidden=include_hidden,
        include_sensitive=include_sensitive,
        include_archives=include_archives,
        exclude=exclude,
    )
    if not manifest.files:
        raise http.CloudError("no files remain after applying source upload exclusions.")

    with tempfile.NamedTemporaryFile(prefix="strix-source-", suffix=".zip", delete=False) as handle:
        archive_path = Path(handle.name)
    try:
        _write_archive(archive_path, manifest.files)
    except BaseException:
        archive_path.unlink(missing_ok=True)
        raise
    archive_bytes = archive_path.stat().st_size
    if archive_bytes > MAX_ARCHIVE_BYTES:
        archive_path.unlink(missing_ok=True)
        raise _archive_too_large_error(manifest, archive_bytes)
    digest = _sha256(archive_path)
    return SourceBundle(manifest, archive_path, archive_bytes, digest)


_LARGEST_FILES_SHOWN = 5


def select_source(
    source: Path,
    *,
    include_hidden: bool = False,
    include_sensitive: bool = False,
    include_archives: bool = False,
    exclude: list[str] | None = None,
) -> SourceManifest:
    excluded: Counter[str] = Counter()
    selected: list[SelectedFile] = []
    patterns = [*_load_ignore_patterns(source), *(exclude or [])]
    _validate_patterns(patterns)
    total_bytes = 0
    for relative in _candidate_paths(
        source,
        include_hidden=include_hidden,
        patterns=patterns,
        excluded=excluded,
    ):
        archive_name = relative.as_posix()
        reason = _exclusion_reason(
            relative,
            include_hidden=include_hidden,
            include_sensitive=include_sensitive,
            include_archives=include_archives,
            patterns=patterns,
        )
        if reason:
            excluded[reason] += 1
            continue
        path = source / relative
        try:
            info = path.lstat()
        except OSError:
            excluded["unreadable"] += 1
            continue
        if not stat.S_ISREG(info.st_mode):
            excluded["symlink_or_non_file"] += 1
            continue
        try:
            info = _selection_stat(path, info, archive_name)
        except OSError as exc:
            raise http.CloudError(f"could not inspect {archive_name}: {exc}") from exc
        if not include_archives and _has_archive_magic(path):
            excluded["nested_archive"] += 1
            continue
        if info.st_size > MAX_FILE_BYTES:
            raise http.CloudError(
                f"{archive_name} is larger than the 25 MB per-file limit; exclude it explicitly."
            )
        selected.append(
            SelectedFile(
                path=path,
                archive_name=archive_name,
                size=info.st_size,
                device=info.st_dev,
                inode=info.st_ino,
                mtime_ns=info.st_mtime_ns,
                ctime_ns=info.st_ctime_ns,
            )
        )
        total_bytes += info.st_size
        if len(selected) > MAX_FILES:
            raise http.CloudError(
                f"source contains more than {MAX_FILES:,} files; narrow --source or add exclusions."
            )
        if total_bytes > MAX_TOTAL_BYTES:
            raise http.CloudError(
                "selected source is larger than the 250 MB expanded-size limit; narrow --source "
                "or add --exclude patterns."
            )
    selected.sort(key=lambda item: item.archive_name)
    return SourceManifest(
        source,
        tuple(selected),
        excluded,
        include_hidden,
        include_sensitive,
        include_archives,
    )


def remove_bundle(bundle: SourceBundle) -> None:
    bundle.archive_path.unlink(missing_ok=True)


def _candidate_paths(
    source: Path,
    *,
    include_hidden: bool,
    patterns: list[str],
    excluded: Counter[str],
) -> Iterator[Path]:
    git_root = _git_root(source)
    if git_root is not None:
        git = shutil.which("git")
        if git is not None:
            yield from _git_candidate_paths(git, git_root, source)
            return
    yield from _walk_candidate_paths(
        source,
        include_hidden=include_hidden,
        patterns=patterns,
        excluded=excluded,
    )


def _git_candidate_paths(git: str, git_root: Path, source: Path) -> Iterator[Path]:
    """Stream Git's NUL-delimited manifest without buffering an unbounded repository."""
    relative_source = source.relative_to(git_root)
    command = [
        git,
        "-C",
        str(git_root),
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
    ]
    if relative_source != Path():
        command.append(relative_source.as_posix())
    try:
        process = subprocess.Popen(  # noqa: S603  # nosec B603
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise http.CloudError(f"could not enumerate Git source files: {exc}") from exc
    assert process.stdout is not None
    buffer = b""
    count = 0
    try:
        while chunk := process.stdout.read(64 * 1024):
            buffer += chunk
            records = buffer.split(b"\0")
            buffer = records.pop()
            for raw in records:
                relative = _git_relative_path(raw, relative_source)
                if relative is None:
                    continue
                count += 1
                _check_candidate_limit(count)
                yield relative
        if buffer:
            raise http.CloudError("Git returned a malformed source file manifest.")
        if process.wait() != 0:
            raise http.CloudError("Git could not enumerate the source directory.")
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def _walk_candidate_paths(
    source: Path,
    *,
    include_hidden: bool,
    patterns: list[str],
    excluded: Counter[str],
) -> Iterator[Path]:
    """Walk top-down so excluded dependency, VCS, and hidden trees are never traversed."""
    count = 0
    stack: list[tuple[Path, _ScandirIterator]] = []
    try:
        stack.append((source, os.scandir(source)))
        while stack:
            root_path, entries = stack[-1]
            try:
                entry = next(entries)
            except StopIteration:
                entries.close()
                stack.pop()
                continue
            count += 1
            _check_candidate_limit(count)
            path = root_path / entry.name
            relative = path.relative_to(source)
            try:
                is_directory = entry.is_dir(follow_symlinks=False)
                is_symlink = entry.is_symlink()
            except OSError:
                excluded["unreadable"] += 1
                continue
            if is_directory:
                reason = _pruned_directory_reason(
                    relative,
                    include_hidden=include_hidden,
                    patterns=patterns,
                )
                if reason:
                    excluded[reason] += 1
                    continue
                try:
                    stack.append((path, os.scandir(path)))
                except OSError:
                    excluded["unreadable"] += 1
                continue
            if is_symlink:
                excluded["symlink_or_non_file"] += 1
                continue
            yield relative
    except OSError as exc:
        raise http.CloudError(f"could not enumerate source directory {source}: {exc}") from exc
    finally:
        for _, entries in stack:
            entries.close()


def _git_root(source: Path) -> Path | None:
    git = shutil.which("git")
    if git is None:
        return None
    result = subprocess.run(  # noqa: S603  # nosec B603
        [git, "-C", str(source), "rev-parse", "--show-toplevel"],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    try:
        return Path(result.stdout.strip()).resolve()
    except OSError:
        return None


def _write_archive(destination: Path, files: tuple[SelectedFile, ...]) -> None:
    with zipfile.ZipFile(
        destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as archive:
        for item in files:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(item.path, flags)
            except OSError as exc:
                raise http.CloudError(f"could not safely read {item.archive_name}: {exc}") from exc
            with os.fdopen(descriptor, "rb") as source_file:
                _check_file_identity(item, source_file.fileno())
                info = zipfile.ZipInfo(item.archive_name)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                with archive.open(info, "w", force_zip64=True) as target:
                    remaining = item.size
                    while remaining:
                        chunk = source_file.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise http.CloudError(
                                f"{item.archive_name} changed while the source archive was being "
                                "built; retry."
                            )
                        target.write(chunk)
                        remaining -= len(chunk)
                    _check_file_identity(item, source_file.fileno())
                    if source_file.read(1):
                        raise http.CloudError(
                            f"{item.archive_name} changed while the source archive was being "
                            "built; retry."
                        )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
