"""Hatchling build hook that bundles the Go TUI and Rust saved-report executables."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import sysconfig
import tomllib
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


def _build_bindings(root: Path, cargo: str) -> dict[str, Path]:
    """Resolve prebuilt extensions and compile the rest in one Cargo invocation."""
    workspace = root / "strix"
    target = root / "reporting" / "target" / "bindings"
    manifest = tomllib.loads((workspace / "Cargo.toml").read_text(encoding="utf-8"))
    libraries = {}
    command = [cargo, "build", "--locked", "--release", "--target-dir", str(target)]
    for package in manifest["workspace"]["members"]:
        crate = tomllib.loads((workspace / package / "Cargo.toml").read_text(encoding="utf-8"))
        name = crate["lib"]["name"]
        library = {"win32": f"{name}.dll", "darwin": f"lib{name}.dylib"}.get(
            sys.platform, f"lib{name}.so"
        )
        if prebuilt := os.environ.get(f"STRIX_{name.upper()}_EXTENSION"):
            built = Path(prebuilt).resolve(strict=True)
            if built.name != library:
                raise ValueError(f"Expected a native {name} library named {library}")
        else:
            command.extend(["--package", crate["package"]["name"]])
            built = target / "release" / library
        libraries[package] = built

    if "--package" in command:
        env = dict(os.environ, PYO3_PYTHON=sys.executable, PYO3_BUILD_EXTENSION_MODULE="1")
        subprocess.run(command, cwd=workspace, env=env, check=True)  # noqa: S603
    return libraries


class CustomBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    """Build the Rust package and bundle both executables for a platform wheel.

    The sidecar is the only interactive interface, so every wheel is a
    platform wheel and a missing Go toolchain is a build failure.
    """

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        root = Path(self.root)
        if version != "editable":
            go = shutil.which("go")
            if not go:
                raise RuntimeError("Go 1.24 or newer is required to build the Bubble Tea TUI")
        cargo = shutil.which("cargo")
        if not cargo:
            raise RuntimeError("Cargo is required to build the native reporting package")
        extension = "__init__.pyd" if os.name == "nt" else "__init__.abi3.so"
        for package, built in _build_bindings(root, cargo).items():
            if version != "editable":
                build_data["force_include"][str(built)] = (
                    Path("strix") / package / extension
                ).as_posix()
                continue
            destination = root / "strix" / package / extension
            if not destination.exists() or destination.read_bytes() != built.read_bytes():
                staged = destination.with_suffix(f".{os.getpid()}.tmp")
                try:
                    shutil.copy2(built, staged)
                    staged.replace(destination)
                finally:
                    staged.unlink(missing_ok=True)
        if version == "editable":
            return

        executable = "strix-tui.exe" if os.name == "nt" else "strix-tui"
        output = root / "build" / "sidecar" / executable
        output.parent.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        env["CGO_ENABLED"] = "0"
        subprocess.run(  # noqa: S603 - fixed build command using the resolved Go binary
            [
                go,
                "build",
                "-trimpath",
                "-ldflags=-s -w",
                "-o",
                str(output),
                "./cmd/strix-tui",
            ],
            cwd=root / "strix" / "interface" / "tui",
            env=env,
            check=True,
        )

        build_data["force_include"][str(output)] = f"strix/bin/{executable}"
        report = "strix-report.exe" if os.name == "nt" else "strix-report"
        target = root / "reporting" / "target"
        command = [cargo, "build", "--locked", "--release", "--target-dir", str(target)]
        # Linux release wheels use a static musl binary to preserve their glibc floor.
        triple = os.environ.get("STRIX_REPORT_BUILD_TARGET")
        if triple:
            command.extend(["--target", triple])
            target /= triple
        subprocess.run(command, cwd=root / "reporting", check=True)  # noqa: S603
        native = output.with_name(report)
        shutil.copy2(target / "release" / report, native)
        build_data["force_include"][str(native)] = f"strix/bin/{report}"
        license_file = root / "reporting" / "DEJAVU-LICENSE.txt"
        build_data["force_include"][str(license_file)] = "strix/bin/DEJAVU-LICENSE.txt"
        build_data["pure_python"] = False
        platform_tag = os.environ.get("STRIX_WHEEL_PLATFORM_TAG")
        if not platform_tag:
            platform_tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")
        build_data["tag"] = f"cp312-abi3-{platform_tag}"
