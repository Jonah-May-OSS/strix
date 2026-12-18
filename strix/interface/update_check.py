"""Update notifications and self-update for the strix CLI.

Follows the pattern used by tools like gh, uv, and pip: a background,
rate-limited (once per 24h) check against the release source, a cached
result in ``~/.strix``, a non-intrusive notice with the upgrade command
for the detected install method, and a ``strix --update`` self-update
path for the standalone binary install.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Prompt

from strix.interface.viewer.native import executable, run_native
from strix.telemetry._common import get_version


logger = logging.getLogger(__name__)

GITHUB_REPO = "usestrix/strix"
PYPI_PACKAGE = "strix-agent"
REQUEST_TIMEOUT_SECONDS = 5

_CACHE_PATH = Path.home() / ".strix" / "update-check.json"

_background_thread: threading.Thread | None = None


def _is_disabled() -> bool:
    return bool(os.environ.get("STRIX_NO_UPDATE_CHECK")) or any(
        os.environ.get(key)
        for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI")
    )


def is_binary_install() -> bool:
    return bool(getattr(sys, "frozen", False))


def get_install_method() -> str:
    if is_binary_install():
        return "binary"
    prefix = str(Path(sys.prefix)).replace("\\", "/")
    if "/pipx/" in prefix or prefix.endswith("/pipx"):
        return "pipx"
    if "/uv/tools/" in prefix:
        return "uv"
    return "pip"


def get_upgrade_command(method: str | None = None) -> str:
    method = method or get_install_method()
    commands = {
        "binary": "strix --update",
        "pipx": "pipx upgrade strix-agent",
        "uv": "uv tool upgrade strix-agent",
        "pip": "pip install --upgrade strix-agent",
    }
    return commands[method]


_cache_lock = threading.Lock()


def _metadata(operation: str, **fields: object) -> dict[str, Any]:
    """Use the bundled release policy. An unavailable helper disables notifications."""
    try:
        binary = executable("strix-report", "STRIX_REPORT_BIN")
        if binary is None:
            return {}
        request = json.dumps({"operation": operation, **fields}).encode()
        response = json.loads(run_native([str(binary), "update-metadata"], request, timeout=5))
        return response if isinstance(response, dict) else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        logger.debug("update metadata unavailable", exc_info=True)
        return {}


def _cache(operation: str, **fields: object) -> dict[str, Any]:
    # Serialize the UI's skip action with the background refresh.
    with _cache_lock:
        return _metadata(operation, cache=str(_CACHE_PATH), **fields)


def _fetch_latest_version() -> str | None:
    import requests  # noqa: PLC0415 - cached notifications are offline

    try:
        if is_binary_install():
            with requests.get(
                f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as response:
                response.raise_for_status()
                tag = response.json().get("tag_name", "")
            return tag.lstrip("v") or None
        with requests.get(
            f"https://pypi.org/pypi/{PYPI_PACKAGE}/json",
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            version = response.json().get("info", {}).get("version")
        return str(version) if version else None
    except Exception:  # noqa: BLE001
        logger.debug("update check failed", exc_info=True)
        return None


def _fetch_asset_digest(version: str, filename: str) -> str | None:
    """Return the expected sha256 (hex) for a release asset, if the API provides one."""
    import requests  # noqa: PLC0415 - cached notifications are offline

    try:
        with requests.get(
            f"https://api.github.com/repos/{GITHUB_REPO}/releases/tags/v{version}",
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            assets = response.json().get("assets", [])
        for asset in assets:
            if asset.get("name") == filename:
                digest = asset.get("digest") or ""
                if digest.startswith("sha256:"):
                    return digest.removeprefix("sha256:")
    except Exception:  # noqa: BLE001
        logger.debug("release asset digest lookup failed", exc_info=True)
    return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def skip_version(version: str) -> None:
    _cache("skip", version=version)


def _refresh_cache() -> None:
    latest = _fetch_latest_version()
    if latest:
        _cache("record", version=latest)


def start_background_check() -> None:
    """Only refresh stale metadata when the user permits background checks."""
    global _background_thread  # noqa: PLW0603
    if _is_disabled() or (_background_thread is not None and _background_thread.is_alive()):
        return
    if _cache("status", current=get_version(), respect_skip=True).get("fresh") is not False:
        return
    _background_thread = threading.Thread(target=_refresh_cache, daemon=True)
    _background_thread.start()


def get_available_update(*, respect_skip: bool = True) -> str | None:
    if _is_disabled():
        return None
    if _background_thread is not None:
        _background_thread.join(timeout=0.2)
    latest = _cache("status", current=get_version(), respect_skip=respect_skip).get("available")
    return latest if isinstance(latest, str) else None


def notify_update(console: Console) -> None:
    latest = get_available_update()
    if not latest:
        return
    console.print(
        f"[#eab308]A new version of strix is available:[/] "
        f"[dim]{get_version()}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
        f"  [dim]·[/]  [#60a5fa]{get_upgrade_command()}[/]"
    )
    console.print()


def run_package_upgrade(console: Console, method: str) -> bool:
    """Upgrade a package-manager install by running its upgrade command."""
    command = get_upgrade_command(method).split()
    console.print(f"[dim]Running[/] [#60a5fa]{' '.join(command)}[/]")
    try:
        result = subprocess.run(command, check=False)  # noqa: S603
    except OSError as e:
        console.print(f"[bold red]Update failed:[/] {e}")
        return False
    if result.returncode != 0:
        console.print(
            f"[bold red]Update failed[/] [dim](exit code {result.returncode}).[/] "
            f"Run it manually: [#60a5fa]{get_upgrade_command(method)}[/]"
        )
        return False
    console.print("[#22c55e]✓ strix updated — restart the scan to use the new version[/]")
    return True


def prompt_update_if_available(console: Console) -> bool:
    """Offer an interactive update before a scan starts.

    Returns True if strix was updated (caller should re-exec / exit).
    """
    latest = get_available_update()
    if not latest or not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    console.print()
    console.print(
        f"[#eab308]A new version of strix is available:[/] "
        f"[dim]{get_version()}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
    )
    console.print(
        "[dim]  y — update now    n — not now (ask again next run)    s — skip this version[/]"
    )
    choice = Prompt.ask("Update strix?", choices=["y", "n", "s"], default="n")
    console.print()
    if choice == "s":
        skip_version(latest)
        return False
    if choice != "y":
        return False
    method = get_install_method()
    if method == "binary":
        return self_update(console, version=latest)
    return run_package_upgrade(console, method)


def restart_env() -> dict[str, str]:
    """Environment for re-exec'ing the binary after a self-update.

    The PyInstaller bootloader marks its child process via environment
    variables (``_MEIPASS2`` on older versions, ``_PYI_*`` on 6.x) that
    point at the already-extracted archive of the *running* version. If
    they leak into the re-exec'd process, the new binary skips extraction
    and runs the old code, so the update never appears to take effect.
    Library-path variables the bootloader overrode are restored from the
    ``*_ORIG`` copies it saved.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "_MEIPASS2" and not key.startswith("_PYI_")
    }
    for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
        orig = env.pop(f"{var}_ORIG", None)
        if orig is not None:
            env[var] = orig
        elif var in os.environ:
            env.pop(var, None)
    return env


def restart_after_update() -> None:
    """Replace the current process with the freshly updated binary."""
    os.execve(sys.executable, sys.argv, restart_env())  # noqa: S606  # nosec B606


def _download_and_replace(version: str, target: str, console: Console) -> bool:
    import requests  # noqa: PLC0415 - cached notifications are offline

    is_windows = target.startswith("windows")
    archive_ext = ".zip" if is_windows else ".tar.gz"
    filename = f"strix-{version}-{target}{archive_ext}"
    url = f"https://github.com/{GITHUB_REPO}/releases/download/v{version}/{filename}"
    binary_name = f"strix-{version}-{target}" + (".exe" if is_windows else "")
    current_exe = Path(sys.executable).resolve()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        archive_path = tmp_dir / filename
        console.print(f"[dim]Downloading[/] {url}")
        with requests.get(  # nosec B113
            url,
            stream=True,
            timeout=REQUEST_TIMEOUT_SECONDS * 12,
        ) as response:
            response.raise_for_status()
            with archive_path.open("wb") as f:
                for chunk in response.iter_content(chunk_size=1 << 20):
                    f.write(chunk)

        expected_digest = _fetch_asset_digest(version, filename)
        if expected_digest:
            actual_digest = _sha256_file(archive_path)
            if actual_digest != expected_digest:
                raise RuntimeError(
                    f"checksum mismatch for {filename}: "
                    f"expected sha256 {expected_digest}, got {actual_digest}"
                )
        else:
            console.print("[dim yellow]No published checksum available; skipping verification[/]")

        if is_windows:
            with zipfile.ZipFile(archive_path) as zf:
                zf.extract(binary_name, tmp_dir)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                tf.extract(binary_name, tmp_dir, filter="data")

        new_binary = tmp_dir / binary_name
        new_binary.chmod(new_binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        staged = current_exe.with_name(current_exe.name + ".new")
        try:
            shutil.copy2(new_binary, staged)
            if is_windows:
                # Windows can't replace a running executable in place; move it aside first.
                old = current_exe.with_name(current_exe.name + ".old")
                old.unlink(missing_ok=True)
                current_exe.rename(old)
                try:
                    staged.replace(current_exe)
                except Exception:
                    old.rename(current_exe)
                    raise
            else:
                staged.replace(current_exe)
        except Exception:
            staged.unlink(missing_ok=True)
            raise
    return True


def self_update(console: Console | None = None, version: str | None = None) -> bool:
    """Replace the running standalone binary with the latest release.

    Returns True on success. For package-manager installs this only
    prints the right upgrade command and returns False.
    """
    console = console or Console()

    if not is_binary_install():
        method = get_install_method()
        console.print(
            f"[#eab308]This strix was installed via {method};[/] "
            f"upgrade it with: [#60a5fa]{get_upgrade_command(method)}[/]"
        )
        return False

    latest = version or _fetch_latest_version()
    current = get_version()
    release = latest and _metadata(
        "release",
        current=current,
        version=latest,
        system=platform.system(),
        machine=platform.machine(),
    )
    if not release:
        console.print("[bold red]Could not determine or validate the latest strix version.[/]")
        return False
    latest = release["version"]
    if not release["newer"]:
        console.print(f"[#22c55e]strix {current} is already the latest version.[/]")
        return True

    target = release["target"]
    if not target:
        console.print(
            f"[bold red]No prebuilt binary for this platform "
            f"({platform.system()}/{platform.machine()}).[/]"
        )
        return False

    try:
        _download_and_replace(latest, target, console)
    except Exception as e:  # noqa: BLE001
        logger.debug("self-update failed", exc_info=True)
        console.print(f"[bold red]Update failed:[/] {e}")
        console.print(
            "[dim]You can reinstall manually with:[/] "
            "[#60a5fa]curl -sSL https://strix.ai/install | bash[/]"
        )
        return False

    _cache("record", version=latest)
    console.print(f"[#22c55e]✓ Updated strix to {latest}[/]")
    return True
