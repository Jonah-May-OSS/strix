# ruff: noqa: INP001
"""Compare stdout before measuring fresh Linux subprocesses. Run from the project root."""

from __future__ import annotations

import hashlib
import json
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path("benchmarks/rust-report")
BIN = ROOT / "target/report-bench"
PYTHON = [sys.executable, str(ROOT / "reference.py")]
MODES = ("summary", "json", "markdown", "github", "jira")


def output_hash(command: list[str]) -> str:
    with tempfile.TemporaryFile() as out:
        subprocess.run(command, stdout=out, check=True)  # noqa: S603
        out.seek(0)
        return hashlib.file_digest(out, "sha256").hexdigest()


def rust_command(args: list[str]) -> list[str]:
    return [str(BIN), *args, *(["--project", "DEMO"] if args[0] == "jira" else [])]


def reject(*args: str) -> None:
    result = subprocess.run(rust_command(list(args)), capture_output=True, check=False)  # noqa: S603
    if result.returncode != 1:
        raise RuntimeError(f"expected rejection for {args}")


def edge_checks() -> None:
    with tempfile.TemporaryDirectory() as directory:
        p = Path(directory) / "fixture.json"
        for bad in ("{}", "[", "[] trailing", "[null]"):
            p.write_text(bad)
            reject("json", str(p))
        p.write_text('[{"id":"x"},{"id":"x"}]')
        reject("github", str(p), "x")
        reject("jira", str(p), "missing")
        p.write_text('[{"id":"x","update_history":123}]')
        reject("markdown", str(p))
        for data in ([], [{"id": "x", "severity": " HIGH "}, {}, {"severity": "Info"}]):
            p.write_text(json.dumps(data))
            for mode in ("summary", "json", "markdown"):
                args = [mode, str(p)]
                assert output_hash(rust_command(args)) == output_hash([*PYTHON, *args])
        p.write_text(
            json.dumps(
                [
                    {
                        "id": "x",
                        "title": "  Multi\nline  🌍",
                        "cvss": 0,
                        "evidence": "private",
                        "remediation_steps": ["first", "second"],
                    }
                ]
            ),
            encoding="utf-8-sig",
        )
        for mode in ("github", "jira"):
            args = [mode, str(p), "x"]
            assert output_hash(rust_command(args)) == output_hash([*PYTHON, *args])


def compare(count: int, mode: str, repeats: int) -> None:
    path = ROOT / f"target/report-{count}.json"
    args = [mode, str(path)]
    if mode in {"github", "jira"}:
        args.append(f"vuln-{count - 1:06d}")
    commands = {"python": [*PYTHON, *args], "rust": rust_command(args)}
    hashes = {output_hash(cmd) for cmd in commands.values()}
    if len(hashes) != 1:
        raise RuntimeError(f"output mismatch for {count} {mode}")
    samples: dict[str, list[list[float]]] = {key: [] for key in commands}
    for i in range(repeats):
        for key in list(commands)[:: 1 if i % 2 == 0 else -1]:
            result = subprocess.check_output(  # noqa: S603
                [str(ROOT / "target/measure"), *commands[key]],
                text=True,
            )
            samples[key].append([float(x) for x in result.split()])
    for key, values in samples.items():
        wall, cpu, kib = (statistics.median(column) for column in zip(*values, strict=True))
        sys.stdout.write(
            f"{count},{mode},{key},{wall * 1000:.3f},{cpu * 1000:.3f},"
            f"{kib:.0f},{count / wall:.0f}\n"
        )
        sys.stdout.flush()


if __name__ == "__main__":
    edge_checks()
    sys.stdout.write("rows,mode,runtime,wall_ms,cpu_ms,peak_kib,rows_per_second\n")
    for size in (1, 1000, 50000):
        for operation in MODES:
            compare(size, operation, 5)
