# Offline reporting benchmark

The [standalone Rust reporter](../../reporting/README.md) reads a local JSON array and writes to stdout. It performs no network requests. It has no submission mode. The main application does not depend on it.

## Reproduce on Linux x86-64

Use a Python 3.12+ environment with this checkout's development dependencies, a C compiler, Cargo, and the x86_64-unknown-linux-musl Rust target. Run from the repository root.

```sh
b=benchmarks/rust-report
export PYTHONPATH="$PWD"
export STRIX_TELEMETRY=0
export LITELLM_LOCAL_MODEL_COST_MAP=True
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
cargo build --locked --release --target x86_64-unknown-linux-musl --manifest-path reporting/Cargo.toml
mkdir -p "$b/target"
cp reporting/target/x86_64-unknown-linux-musl/release/strix-report "$b/target/report-bench"
cc -O2 -Wall -Wextra "$b/measure.c" -o "$b/target/measure"
python "$b/fixtures.py"
python "$b/compare.py" > "$b/target/results.csv"
```

The executable accepts `summary FILE`, `json FILE`, `markdown FILE`, `github FILE ID` and `jira FILE ID --project DEMO`. For example, run `benchmarks/rust-report/target/report-bench summary benchmarks/rust-report/target/report-1000.json`. Ticket output is only the request body. The benchmark selects the DEMO project and Task type. Always check the exit code before using output. A malformed input can leave partial streamed output.

## What the comparison covers

The fixture generator expands the existing report writer test fixture to 1, 1,000 and 50,000 records, varying Unicode text, severity, dependency metadata and evidence. The largest file is 35,047,013 bytes. These are generated test records. No customer reports were used.

The Python adapter calls the checkout's severity counter, Markdown renderer, finding selector and ticket payload builder. JSON round-trip uses the standard library with sorted keys and compact output. Both sides read the full file, including duplicate-ID detection for tickets. The chosen ID is last. SHA-256 hashes of stdout must agree before timing each pair. Additional checks exercise invalid input, duplicate and missing IDs, empty arrays, UTF-8 BOM and Unicode.

Five fresh processes per cell alternate execution order after the correctness pass. The launcher measures elapsed time from fork through exit, user plus system CPU time and peak RSS via Linux wait4. Stdout goes to /dev/null for timing. Files were warm in a temporary filesystem. Container startup, network requests and storage latency are excluded. CPU readings of zero for tiny operations mean the process ran below the accounting resolution. Peak RSS is process memory, excluding container and filesystem cache costs.

Rust streams records and holds at most a record plus bounded I/O buffers and the selected ticket. Python loads the complete array. This comparison measures two implementations and their import costs. It does not isolate the effect of the language. Large individual fields still increase memory use.

Markdown covers ordinary text findings and dependency metadata. The original benchmark omitted rich evidence and revision history. These now have separate Rust integration tests. Arbitrary Unicode normalization, unusual numeric representations and malformed field types outside these fixtures can differ. The payloads are unsuitable as substitutes for reviewed production submissions.

## Image comparison

```sh
python "$b/stage.py"
docker build --network none --target rust -t local/report-bench-rust:trial "$b/target/images"
docker build --network none --target python -t local/report-bench-python:trial "$b/target/images"
docker image ls --tree
```

The build context includes only the staged source files and static binary. The Python Alpine image supports summary, JSON and ticket payloads. Its slim build excludes the Markdown writer and its dependencies. The scratch image also includes the Rust Markdown subset. The timing comparison uses the full Python reporting environment for every operation, separate from this packaging exercise.

## Measured results

Historical trial at `026d76f3` on Linux amd64 using Rust 1.100.0, static musl release, Python 3.12.16 with compiled project bytecode, and the Python reporting code at `6d01a305`. All 15 paired outputs matched. See [results.csv](results.csv) for the complete timing, CPU, memory and throughput measurements.

| 50,000 records | Python ms | Rust ms | Speedup | Python peak MiB | Rust peak MiB | Rust rows/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| summary | 867.4 | 150.2 | 5.78x | 158.3 | 0.625 | 332,929 |
| json | 919.7 | 784.0 | 1.17x | 192.3 | 0.625 | 63,773 |
| markdown | 1326.9 | 871.7 | 1.52x | 158.3 | 0.625 | 57,359 |
| github | 540.3 | 129.3 | 4.18x | 162.7 | 0.625 | 386,647 |
| jira | 474.8 | 133.9 | 3.55x | 162.6 | 0.625 | 373,544 |

Docker reported 304 kB compressed content for Rust and 17 MB for Python. The static binary was 596,512 bytes. Both packaged images passed summary and GitHub payload smoke checks. These sizes cover only the offline tools.
