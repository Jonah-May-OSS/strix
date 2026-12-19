import io
import json
import platform
import sys
import time
from pathlib import Path

import pytest
from rich.console import Console
from rich.prompt import Prompt

from strix.interface import update_check
from strix.interface.viewer.native import run_native
from strix.utils import local_policy


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "_CACHE_PATH", tmp_path / "update-check.json")
    monkeypatch.setattr(update_check, "_background_thread", None)
    monkeypatch.delenv("STRIX_NO_UPDATE_CHECK", raising=False)
    for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI"):
        monkeypatch.delenv(key, raising=False)


def test_notify_update_uses_one_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(json.dumps({"latest_version": "9.9.9"}))
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setattr(update_check, "is_binary_install", lambda: False)
    monkeypatch.setattr(sys, "prefix", "/home/me/uv/tools/strix")
    calls: list[str] = []

    def worker(command: list[str], data: bytes, *, timeout: int) -> bytes:
        calls.append(json.loads(data)["operation"])
        return run_native(command, data, timeout=timeout)

    monkeypatch.setattr(update_check, "run_native", worker)
    output = io.StringIO()
    update_check.notify_update(Console(file=output, width=120))
    assert calls == ["notice"]
    assert "1.0.0 → 9.9.9" in output.getvalue()
    assert "uv tool upgrade strix-agent" in output.getvalue()


@pytest.mark.parametrize("choice", ["s", "n", "y"])
def test_interactive_notice(monkeypatch: pytest.MonkeyPatch, choice: str) -> None:
    update_check._CACHE_PATH.write_text(json.dumps({"latest_version": "v9.9.9"}))
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(Prompt, "ask", lambda *_args, **_kwargs: choice)
    installs: list[str] = []

    def install(_console: Console, version: str) -> bool:
        installs.append(version)
        return True

    monkeypatch.setattr(update_check, "self_update", install)
    output = io.StringIO()
    assert update_check.prompt_update_if_available(Console(file=output)) is (choice == "y")
    assert "update now" in output.getvalue()
    assert installs == (["9.9.9"] if choice == "y" else [])
    assert update_check.get_available_update() == (None if choice == "s" else "9.9.9")
    assert update_check.get_available_update(respect_skip=False) == "9.9.9"


def test_get_available_update_disabled_by_env(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setenv("STRIX_NO_UPDATE_CHECK", "1")
    assert update_check.get_available_update() is None


def test_get_available_update_disabled_in_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "9.9.9", "checked_at": time.time()})
    )
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setenv("CI", "true")
    assert update_check.get_available_update() is None


def test_get_available_update_corrupt_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text("{not json")
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.get_available_update() is None


def test_background_check_skipped_when_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "1.0.0", "checked_at": time.time()})
    )
    called = False

    def fake_refresh() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(update_check, "_refresh_cache", fake_refresh)
    update_check.start_background_check()
    assert update_check._background_thread is None
    assert called is False


def test_background_check_runs_when_stale(monkeypatch: pytest.MonkeyPatch) -> None:
    update_check._CACHE_PATH.write_text(
        json.dumps({"latest_version": "1.0.0", "checked_at": time.time() - 2 * 24 * 60 * 60})
    )
    monkeypatch.setattr(update_check, "_fetch_latest_version", lambda: "1.2.3")
    update_check.start_background_check()
    assert update_check._background_thread is not None
    update_check._background_thread.join(timeout=5)
    cache = json.loads(update_check._CACHE_PATH.read_text())
    assert cache["latest_version"] == "1.2.3"


def test_self_update_non_binary_prints_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: False)
    buffer = io.StringIO()
    assert update_check.self_update(Console(file=buffer)) is False
    assert "upgrade" in buffer.getvalue()


def test_self_update_already_latest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "_fetch_latest_version", lambda: "1.0.0")
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    assert update_check.self_update() is True


def test_environment_worker_only_sees_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRIVATE_SETTING", "local-only-value")

    def worker(operation: str, *, child: str, keys: list[str]) -> list[bool]:
        assert operation == "environment"
        assert child == "restart"
        assert "PRIVATE_SETTING" in keys
        assert "local-only-value" not in keys
        return [True] * len(keys)

    monkeypatch.setattr(local_policy, "local_policy", worker)
    assert update_check.restart_env()["PRIVATE_SETTING"] == "local-only-value"


def test_restart_env_restores_library_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LD_LIBRARY_PATH", "/stale/_MEIold/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/usr/lib/custom")
    monkeypatch.setenv("DYLD_LIBRARY_PATH", "/stale/_MEIold/lib")
    monkeypatch.delenv("DYLD_LIBRARY_PATH_ORIG", raising=False)

    env = update_check.restart_env()

    assert env["LD_LIBRARY_PATH"] == "/usr/lib/custom"
    assert "LD_LIBRARY_PATH_ORIG" not in env
    assert "DYLD_LIBRARY_PATH" not in env


def test_update_worker_protocol(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("HTTPS_PROXY", "ALL_PROXY", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv("STRIX_REQUIRE_PQC", "1")
    monkeypatch.setattr(update_check, "executable", lambda *_: tmp_path / "report")
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)

    def worker(command: list[str], data: bytes, *, timeout: int) -> bytes:
        assert command == [str(tmp_path / "report"), "update-download"]
        assert json.loads(data) == {"operation": "latest", "binary": True, "strict": True}
        assert timeout == 10
        return b'{"version":"2.0"}'

    monkeypatch.setattr(update_check, "run_native", worker)
    assert update_check._fetch_latest_version() == "2.0"
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid")
    assert update_check._fetch_latest_version() is None


@pytest.mark.parametrize("verified", [False, True])
def test_publish_only_verified_release(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, verified: bool
) -> None:
    current = tmp_path / "app"
    current.write_bytes(b"original")
    monkeypatch.setattr(sys, "executable", str(current))

    def download(operation: str, *, directory: str, **_: str) -> dict[str, bool]:
        assert operation == "stage"
        (Path(directory) / "strix.new").write_bytes(b"updated")
        return {"staged": verified}

    monkeypatch.setattr(update_check, "_download", download)
    if verified:
        update_check._download_and_replace("2.0", "linux-arm64", Console(file=io.StringIO()))
        assert current.read_bytes() == b"updated"
    else:
        with pytest.raises(RuntimeError, match="Missing verified"):
            update_check._download_and_replace("2.0", "linux-arm64", Console(file=io.StringIO()))
        assert current.read_bytes() == b"original"
    assert all(item.is_file() for item in tmp_path.iterdir())


def test_self_update_uses_linux_arm64_release(monkeypatch: pytest.MonkeyPatch) -> None:
    requested_update: list[tuple[str, str]] = []

    def record_download(version: str, target: str, _console: Console) -> bool:
        requested_update.append((version, target))
        return True

    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "get_version", lambda: "1.0.0")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(update_check, "_download_and_replace", record_download)

    assert update_check.self_update(Console(file=io.StringIO()), version="1.1.0") is True
    assert requested_update == [("1.1.0", "linux-arm64")]


def test_missing_reporter_never_schedules_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "executable", lambda *_: None)
    monkeypatch.setattr(
        update_check, "_fetch_latest_version", lambda: pytest.fail("unexpected fetch")
    )
    update_check.start_background_check()
    assert update_check._background_thread is None
    assert update_check.get_available_update() is None


def test_invalid_release_never_starts_installer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_check, "is_binary_install", lambda: True)
    monkeypatch.setattr(update_check, "get_version", lambda: "unknown")
    monkeypatch.setattr(
        update_check, "_download_and_replace", lambda *_: pytest.fail("unexpected download")
    )
    assert not update_check.self_update(Console(file=io.StringIO()), version="../invalid")
