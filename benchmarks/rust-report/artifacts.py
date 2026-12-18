# ruff: noqa: INP001, PLC0415
"""Python writer entry points and independent CSV and PDF readers for the Rust driver."""

import csv
import json
import sys
from pathlib import Path


def measure_pages(root: Path, native: bool) -> None:
    import os
    import runpy
    import time

    from strix.interface.viewer.native import ReportReader

    if native:
        cache = ReportReader()
    else:
        os.environ["STRIX_REPORT_BIN"] = "disabled"
        source = Path("benchmarks/rust-report/target/baseline/strix/interface/viewer/findings.py")
        cache = runpy.run_path(str(source))["Findings"]()
    times = []
    results = []
    try:
        for number, selected in json.load(sys.stdin):
            start = time.perf_counter()
            if native:
                query = {"page": [str(number)]}
                if selected is not None:
                    query["selected"] = [selected]
                _, data = cache.document(root, "/api/findings", query, None)
            else:
                _, data = cache.page(root, number, selected, None)
            times.append((time.perf_counter() - start) * 1000)
            results.append(json.loads(data) if isinstance(data, bytes) else data)
    finally:
        if isinstance(cache, ReportReader):
            cache.close()
    json.dump([times, results], sys.stdout)


def main() -> None:
    mode, name = sys.argv[1:]
    run = Path(name)
    if mode in {"pages", "baseline-pages"}:
        measure_pages(run, mode == "pages")
        return
    if mode == "csv":
        with run.open(encoding="utf8", newline="") as stream:
            json.dump(list(csv.reader(stream)), sys.stdout)
        return
    if mode == "verify":
        from pypdf import PdfReader

        password = sys.stdin.read()
        doc = PdfReader(run)
        if not doc.is_encrypted or doc.decrypt("wrong") or not doc.decrypt(password):
            raise RuntimeError("PDF password validation failed")
        sys.stdout.write("\n".join(page.extract_text() for page in doc.pages))
        return

    baseline = Path("benchmarks/rust-report/target/baseline").resolve()
    if mode != "bridge":
        if not (baseline / "strix").is_dir():
            raise SystemExit("Extract the Python baseline as described in the benchmark README")
        sys.path.insert(0, str(baseline))
    if mode == "pdf":
        from strix.interface.viewer.report_pdf import encrypt_pdf, generate_report_pdf

        sys.stdout.buffer.write(encrypt_pdf(generate_report_pdf(run), sys.stdin.read()))
        return
    dest = run / mode
    dest.mkdir()
    rows = json.loads((run / "vulnerabilities.json").read_bytes())
    if mode == "python":
        from strix.report.writer import write_vulnerabilities

        write_vulnerabilities(dest, rows, set())
    elif mode == "bridge":
        from strix.report.writer import publish_run

        if publish_run(dest, {}, rows):
            raise RuntimeError("Bridge failed to publish complete artifacts")
    else:
        raise ValueError(mode)


if __name__ == "__main__":
    main()
