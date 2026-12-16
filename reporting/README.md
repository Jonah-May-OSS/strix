# Strix Report

Use one Rust executable to open saved runs, search findings, export reports and prepare tickets. Viewing, search, exports and previews work offline without Python or credentials. Only an explicit ticket submission connects to a tracker. The included example uses fictional inventory records.

## Try it

From the extracted folder on Windows, run the following in PowerShell.

```powershell
.\strix-report.exe list .\strix_runs
.\strix-report.exe search "retention" .\strix_runs
.\strix-report.exe view .\strix_runs\example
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

## Browse and search

Run `strix-report view` to open the most recently modified run under `./strix_runs`. Supply a directory or run name to select another. Open the complete private URL printed in the terminal. The viewer listens on IPv4 loopback and reads only that run. Keep the URL private. Press Ctrl+C to stop it before running another command in the same shell. The [viewer guide](viewer/README.md) covers the data files and standalone viewer.

`list [DIRECTORY]` emits JSON summaries of direct child directories with a run.json, newest first by file modification time. `search QUERY [DIRECTORY]` matches names, targets, status and finding IDs, titles, severity, targets, descriptions, CVEs and CWEs without case sensitivity. Results include a matching finding count. Both commands default to ./strix_runs. They stream one finding at a time and reject malformed reports.

## Encrypted export

Use `export FORMAT INPUT` or the shorter `FORMAT INPUT` for summary, JSON, Markdown, CSV, SARIF, HTML or PDF. To generate an AES-256 encrypted PDF, set a unique, randomly generated password of 12 to 127 printable ASCII characters. Keep passwords out of command history. In PowerShell 7, run the following.

```powershell
$env:STRIX_PDF_PASSWORD = Read-Host "PDF password" -MaskInput
try {
    .\strix-report.exe pdf .\strix_runs\example -o report.pdf
} finally {
    Remove-Item Env:STRIX_PDF_PASSWORD
}
```

PDF requires a new output path. A run directory includes its saved executive report when present. A findings file or stdin produces a findings-only PDF. The embedded DejaVu Sans font covers many scripts. Unsupported body characters appear as Unicode escapes. Use the HTML export for browser font fallback or more complex scripts. Browser Print to PDF produces an unencrypted file. See [font license](DEJAVU-LICENSE.txt).

## Review and submit a ticket

Without a destination, the ticket commands emit only the request body. Adding a destination previews both URL and payload and prints a SHA-256 digest to stderr.

```sh
strix-report github example.json demo-001 --repo acme/private-security
strix-report jira example.json demo-002 --project OPS --site acme.atlassian.net
```

Check the complete preview and tracker visibility. For a deliberate submission, repeat the same command with `--submit DIGEST` using the printed digest. Set `GITHUB_TOKEN` for GitHub.com, or `JIRA_EMAIL` and `JIRA_API_TOKEN` for Jira Cloud. A changed destination or payload requires a new preview. Submission disables redirects and accepts only HTTP 201 with a valid issue receipt. If the outcome is uncertain, check the tracker before retrying.

### Hybrid post-quantum TLS

The Rust ticket client prefers X25519MLKEM768 for TLS 1.3 key exchange and accepts conventional TLS with compatible peers by default. Set `STRIX_REQUIRE_PQC=1` to require that hybrid group for Rust ticket submission. A classical-only server or intercepting proxy will fail in that mode. Certificate validation remains enabled. This setting governs key exchange on the Rust client's connection. It does not change certificate signatures, PDF password encryption, loopback HTTP or the tracker's storage.

The Python ticket and email/feedback relay clients also honor `STRIX_REQUIRE_PQC=1`. They require HTTPS, TLS 1.3, Python 3.15 or newer with `SSLContext.set_groups`, OpenSSL with X25519MLKEM768, and Requests with the TLS pool configuration hook. If unavailable, strict mode stops before sending. Python ticket previews and local browsing remain available. In default mode Python uses its existing platform TLS settings. Other Strix traffic is outside this reporting policy.

## Output contracts

- **summary** returns four viewer-compatible severity buckets. The low bucket includes unknown and informational records.
- **html** renders a self-contained, printable document. All input is escaped as plain text. There are no scripts, remote styles, images or fonts. Counts appear above findings on screen.
- **markdown** includes evidence, code locations, diffs, dependency information, remediation and revision history. Recorded code is fenced as literal text. Narrative fields retain Markdown. Use HTML for viewing untrusted records.
- **csv** writes seven spreadsheet columns in input order. Potential formulas are prefixed with a single quote. This is a standalone inventory, separate from the Python writer's index of per-finding files.
- **sarif** writes SARIF 2.1.0 results with severity, IDs, CVSS and usable relative file locations. Unsafe or absent locations are omitted. It does not infer coverage, provenance, rules or suggested fixes from a findings-only file.
- **json** reserializes the array using serde_json. Whitespace, key ordering and numeric formatting can change. Retain the original as the authoritative record.
- **github** and **jira** return offline request bodies for one exact unique ID. Jira requires a project key and defaults to Task. These JSON files carry the title, ID, severity, CVSS, description, impact and remediation when present. Review free text for sensitive data. Previewing does not read tracker credentials.

## File safety

Use `-o PATH` for reports. The parent directory must exist and support hard links. The command writes a private sibling file first, validates the full input, then links the completed result without overwriting the destination. Unix output files are created with owner-only permissions. Windows uses directory ACLs. Use a trusted private output folder. An interrupted process may leave a hidden temporary file there.

Without `-o`, output streams to stdout. Discard it if the exit code is nonzero. The text exporters stream records. PDF holds rendered pages in memory until encryption finishes. Large HTML reports can still take substantial memory to display in a browser.

## Build and test

From the repository root with stable Rust and a C toolchain for SQLite and AWS-LC, run the following.

```sh
cargo test --locked --manifest-path reporting/Cargo.toml
cargo build --release --locked --manifest-path reporting/Cargo.toml
```

The native binary is in `reporting/target/release`. The distributed Linux x86-64 build targets glibc on Debian 12. The [benchmark harness](../benchmarks/rust-report/README.md) compares five operations with Python and includes generated workloads through 50,000 records.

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
