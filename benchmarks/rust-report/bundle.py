# ruff: noqa: INP001
"""Compare the saved writer's common artifacts before timing fresh processes."""

import csv
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path("benchmarks/rust-report/target")
BASELINE_WRITER = """
import json, sys
from pathlib import Path
from strix.report.writer import write_vulnerabilities
source, dest = map(Path, sys.argv[1:])
dest.mkdir()
write_vulnerabilities(dest, json.loads(source.read_bytes()), set())
"""
REFERENCE = (
    """
import json, sys
from pathlib import Path
baseline = Path("benchmarks/rust-report/target/baseline").resolve()
if not (baseline / "strix").is_dir():
    raise SystemExit("Extract the Python baseline as described in the benchmark README")
sys.path.insert(0, str(baseline))
"""
    + BASELINE_WRITER
)
WRITER = """
import json, sys
from pathlib import Path
from strix.report.writer import publish_run
source, dest = map(Path, sys.argv[1:])
dest.mkdir()
assert not publish_run(dest, {}, json.loads(source.read_bytes()), set())
"""


def check(left: Path, right: Path) -> None:
    name = "vulnerabilities.json"
    if json.loads((left / name).read_bytes()) != json.loads((right / name).read_bytes()):
        raise RuntimeError("JSON mismatch")
    name = "vulnerabilities.csv"
    with (
        (left / name).open(encoding="utf8", newline="") as a,
        (right / name).open(encoding="utf8", newline="") as b,
    ):
        if list(csv.reader(a)) != list(csv.reader(b)):
            raise RuntimeError("index mismatch")
    for md in left.glob("vulnerabilities/*.md"):
        if md.read_bytes() != (right / "vulnerabilities" / md.name).read_bytes():
            raise RuntimeError(f"Markdown mismatch for {md.name}")


def compare(run: Path, size: int) -> None:
    source = run / "vulnerabilities.json"
    shutil.copyfile(ROOT / f"report-{size}.json", source)
    commands = {
        "python": [sys.executable, "-c", REFERENCE, str(source), str(run / "python")],
        "rust": [str(ROOT / "report-bench"), "export", "bundle", str(run), "-o", str(run / "rust")],
    }
    os.environ["STRIX_REPORT_BIN"] = str((ROOT / "report-bench").resolve())
    commands["bridge"] = [sys.executable, "-c", WRITER, str(source), str(run / "bridge")]
    for cmd in commands.values():
        subprocess.run(cmd, check=True)  # noqa: S603
    check(run / "python", run / "rust")
    check(run / "python", run / "bridge")
    samples: dict[str, list[list[float]]] = {key: [] for key in commands}
    for i in range(5):
        for key in list(commands)[:: 1 if i % 2 == 0 else -1]:
            shutil.rmtree(run / key)
            result = subprocess.check_output([str(ROOT / "measure"), *commands[key]])  # noqa: S603
            samples[key].append([float(x) for x in result.split()])
    for key, values in samples.items():
        wall, cpu, kib = (statistics.median(column) for column in zip(*values, strict=True))
        sys.stdout.write(f"{size},{key},{wall * 1000:.3f},{cpu * 1000:.3f},{kib:.0f}\n")


if __name__ == "__main__":
    sys.stdout.write("rows,runtime,wall_ms,cpu_ms,peak_kib\n")
    for count in (1, 1000):
        with tempfile.TemporaryDirectory() as directory:
            compare(Path(directory), count)
