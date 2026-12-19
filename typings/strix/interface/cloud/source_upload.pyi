from collections import Counter
from dataclasses import dataclass
from pathlib import Path

MAX_FILES: int
MAX_FILE_BYTES: int
MAX_TOTAL_BYTES: int
MAX_ARCHIVE_BYTES: int
MAX_CANDIDATE_PATHS: int
MAX_IGNORE_BYTES: int
MAX_IGNORE_PATTERNS: int
MAX_IGNORE_PATTERN_CHARS: int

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
    def total_bytes(self) -> int: ...
    def as_dict(
        self,
        *,
        show_files: bool,
        archive_bytes: int | None = None,
        archive_sha256: str | None = None,
    ) -> dict[str, object]: ...

@dataclass(frozen=True)
class SourceBundle:
    manifest: SourceManifest
    archive_path: Path
    archive_bytes: int
    archive_sha256: str
    def summary(self, *, show_files: bool) -> dict[str, object]: ...

def prepare_source(
    value: str,
    *,
    include_hidden: bool,
    include_sensitive: bool,
    include_archives: bool,
    exclude: list[str],
) -> SourceBundle: ...
def select_source(
    source: Path,
    *,
    include_hidden: bool = False,
    include_sensitive: bool = False,
    include_archives: bool = False,
    exclude: list[str] | None = None,
) -> SourceManifest: ...
def remove_bundle(bundle: SourceBundle) -> None: ...
def _write_archive(destination: Path, files: tuple[SelectedFile, ...]) -> None: ...
def _sha256(path: Path) -> str: ...
def _git_root(source: Path) -> Path | None: ...
