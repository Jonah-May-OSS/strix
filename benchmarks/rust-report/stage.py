# ruff: noqa: INP001
"""Stage only local reporting code. No run data, dependencies, or credentials."""

from pathlib import Path
from shutil import copyfile


base = Path("benchmarks/rust-report")
stage = base / "target/images"
for name in (
    "__init__.py",
    "core/__init__.py",
    "core/paths.py",
    "interface/__init__.py",
    "interface/entrypoint.py",
    "interface/tickets.py",
    "interface/viewer/__init__.py",
    "interface/viewer/transcript.py",
):
    dest = stage / "strix" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    copyfile(Path("strix") / name, dest)
for source in (base / "target/report-bench", base / "reference.py", base / "Dockerfile"):
    copyfile(source, stage / source.name)
