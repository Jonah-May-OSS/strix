# Strix Report

A standalone offline command for reading existing findings. It needs no Python environment, account, API keys, containers or running services. It never runs a scan, submits a ticket or executes evidence. The included example uses fictional inventory records.

For an interactive view of a saved run, use the [standalone Rust viewer](viewer/README.md). It embeds the browser interface and transcript reader.

## Try it

From the extracted folder on Windows, run the following in PowerShell.

```powershell
.\strix-report.exe summary example.json
.\strix-report.exe html example.json -o findings.html
.\strix-report.exe markdown example.json -o findings.md
.\strix-report.exe csv example.json -o findings.csv
.\strix-report.exe sarif example.json -o findings.sarif
.\strix-report.exe json example.json -o normalized.json
.\strix-report.exe github example.json demo-001 -o github.json
.\strix-report.exe jira example.json demo-002 --project OPS --issue-type Task -o jira.json
```

On Linux use `./strix-report`. Replace `example.json` with a run directory containing `vulnerabilities.json`, a path to a JSON array, or `-` for standard input. Paths with spaces need quotes. A missing file fails. An empty array represents zero recorded findings and says nothing about coverage.

Open the HTML locally. Use Print → Save as PDF to make a PDF without contacting a service. Browser PDFs are unencrypted. Use the Python viewer's encrypted PDF feature when encryption is required.

## Output contracts

- **summary** returns four viewer-compatible severity buckets. The low bucket includes unknown and informational records.
- **html** renders a self-contained, printable document. All input is escaped as plain text. There are no scripts, remote styles, images or fonts. Counts appear above findings on screen.
- **markdown** includes evidence, code locations, diffs, dependency information, remediation and revision history. Recorded code is fenced as literal text. Narrative fields retain Markdown. Use HTML for viewing untrusted records.
- **csv** writes seven spreadsheet columns in input order. Potential formulas are prefixed with a single quote. This is a standalone inventory, separate from the Python writer's index of per-finding files.
- **sarif** writes SARIF 2.1.0 results with severity, IDs, CVSS and usable relative file locations. Unsafe or absent locations are omitted. It does not infer coverage, provenance, rules or suggested fixes from a findings-only file.
- **json** reserializes the array using serde_json. Whitespace, key ordering and numeric formatting can change. Retain the original as the authoritative record.
- **github** and **jira** return offline request bodies for one exact unique ID. Jira requires a project key and defaults to Task. These JSON files carry the title, ID, severity, CVSS, description, impact and remediation when present. Review free text for sensitive data. No credentials are read and no submission occurs.

## File safety

Use `-o PATH` for reports. The parent directory must exist and support hard links. The command writes a private sibling file first, validates the full input, then links the completed result without overwriting the destination. Unix output files are created with owner-only permissions. Windows uses directory ACLs. Use a trusted private output folder. An interrupted process may leave a hidden temporary file there.

Without `-o`, output streams to stdout. Discard it if the exit code is nonzero. Streaming memory scales with the largest finding and its rendered output. Large HTML reports can still take substantial memory to display in a browser.

## Build and test

From the repository root with stable Rust, run:

```sh
cargo test --locked --manifest-path reporting/Cargo.toml
cargo build --release --locked --manifest-path reporting/Cargo.toml
```

The native binary is in `reporting/target/release`. For a static Linux x86-64 build, use the `x86_64-unknown-linux-musl` target. The [benchmark harness](../benchmarks/rust-report/README.md) compares five operations with Python and includes generated workloads through 50,000 records.

## Saved transcripts

The separate `strix-transcript` executable reads a local run directory and writes the viewer's `agents` and `events` arrays as JSON to stdout. It reads `run.json`, `.state/agents.json` and the SQLite message history in read-only mode, including committed WAL entries. The executable has no Python dependency. SQLite is bundled, so builds require a C compiler. Treat the output as private. It may contain messages, arguments, results and images.

Build from the repository root and enable it for the viewer in the same shell.

```powershell
cargo build --locked --release --manifest-path reporting/transcript/Cargo.toml
$env:STRIX_TRANSCRIPT_BIN = (Resolve-Path reporting/transcript/target/release/strix-transcript.exe).Path
uv run pytest tests/test_native_transcript.py
```

```sh
cargo build --locked --release --manifest-path reporting/transcript/Cargo.toml
export STRIX_TRANSCRIPT_BIN="$PWD/reporting/transcript/target/release/strix-transcript"
uv run pytest tests/test_native_transcript.py
```

For standalone replay, pass a run directory as the only argument. The viewer uses the absolute path in `STRIX_TRANSCRIPT_BIN` or looks beside its Python interpreter when the variable is unset. Choose a trusted binary. If unavailable, unsuccessful or timed out after 30 seconds, replay falls back to Python. The viewer still checks access, revalidates files, and appends the user's separately stored approval history. A changed transcript requires a full replay. Memory grows with the encoded transcript and its mutable tool events.
