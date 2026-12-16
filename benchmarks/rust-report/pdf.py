# ruff: noqa: INP001
"""Verify encrypted output and time both saved-run PDF renderers on Linux."""

from __future__ import annotations

import json
import secrets
import statistics
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from pypdf import PdfReader


ROOT = Path("benchmarks/rust-report/target")
REFERENCE = """
import sys
from pathlib import Path
baseline = Path("benchmarks/rust-report/target/baseline").resolve()
if not (baseline / "strix").is_dir():
    raise SystemExit("Extract the Python baseline as described in the benchmark README")
sys.path.insert(0, str(baseline))
from strix.interface.viewer.report_pdf import generate_report_pdf, encrypt_pdf
sys.stdout.buffer.write(encrypt_pdf(generate_report_pdf(Path(sys.argv[1])), sys.stdin.read()))
"""


def compare(run: Path, count: int) -> None:
    sample = json.loads(Path("reporting/example.json").read_text(encoding="utf8"))
    rows = [
        {**sample[i % len(sample)], "id": str(i), "title": f"Inventory-{i:05d}"}
        for i in range(count)
    ]
    (run / "run.json").write_text('{"run_name":"Inventory","status":"completed"}')
    (run / "vulnerabilities.json").write_text(json.dumps(rows))
    commands = {
        "python": [sys.executable, "-c", REFERENCE, str(run)],
        "rust": [str(ROOT / "report-bench"), "pdf", str(run), "--password-stdin", "-o", "-"],
    }
    password = secrets.token_urlsafe(24)
    sizes = {}
    samples: dict[str, list[list[float]]] = {key: [] for key in commands}
    for key, cmd in commands.items():
        body = subprocess.check_output(cmd, input=password.encode())  # noqa: S603
        sizes[key] = len(body)
        doc = PdfReader(BytesIO(body))
        if not doc.is_encrypted or doc.decrypt("wrong") or not doc.decrypt(password):
            raise RuntimeError(f"{key} password validation failed")
        text = "\n".join(page.extract_text() for page in doc.pages)
        if any(row["title"] not in text for row in rows):
            raise RuntimeError(f"{key} lost a title")
    for i in range(5):
        for key in list(commands)[:: 1 if i % 2 == 0 else -1]:
            output = subprocess.check_output(  # noqa: S603
                [str(ROOT / "measure"), *commands[key]], input=password.encode()
            )
            samples[key].append([float(x) for x in output.split()])
    for key, values in samples.items():
        wall, cpu, kib = (statistics.median(column) for column in zip(*values, strict=True))
        sys.stdout.write(
            f"{count},{key},{wall * 1000:.3f},{cpu * 1000:.3f},{kib:.0f},{sizes[key]}\n"
        )


if __name__ == "__main__":
    sys.stdout.write("rows,runtime,wall_ms,cpu_ms,peak_kib,pdf_bytes\n")
    with tempfile.TemporaryDirectory() as directory:
        for size in (1, 100):
            compare(Path(directory), size)
