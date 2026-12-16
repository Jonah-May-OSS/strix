# ruff: noqa: INP001
"""Adapter for the actual reporting functions from the archived revision."""

import argparse
import json
import sys
from pathlib import Path


def main() -> None:
    baseline = Path("benchmarks/rust-report/target/baseline").resolve()
    if not (baseline / "strix").is_dir():
        raise SystemExit("Extract the Python baseline as described in the benchmark README")
    sys.path.insert(0, str(baseline))
    mode, name, *extra = sys.argv[1:]
    path = Path(name)
    if mode in {"github", "jira"}:
        from strix.interface.tickets import _finding, _payload  # noqa: PLC0415

        args = argparse.Namespace(
            provider=mode,
            repo="example/demo",
            site="example.atlassian.net",
            project="DEMO",
            issue_type="Task",
        )
        _, result = _payload(args, _finding(path, extra[0]))
    else:
        rows = json.loads(path.read_text(encoding="utf-8-sig"))
        if mode == "summary":
            from strix.interface.viewer.transcript import severity_counts  # noqa: PLC0415

            result = severity_counts(rows)
        elif mode == "markdown":
            from strix.report.writer import render_vulnerability_md  # noqa: PLC0415

            for index, row in enumerate(rows):
                if index:
                    sys.stdout.write("\n")
                sys.stdout.write(render_vulnerability_md(row))
            return
        elif mode == "json":
            result = rows
        else:
            raise ValueError(mode)
    sys.stdout.write(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
