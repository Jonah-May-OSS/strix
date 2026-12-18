# Strix Report

Use one Rust executable to open saved runs, search findings, export reports and prepare tickets. Viewing, search, exports and previews work offline without Python or credentials. Only an explicit ticket submission connects to a tracker. The included example uses fictional inventory records.

## Portable packages

For just the reporter, open **Actions → Portable reports** in your trusted GitHub fork and select a successful main-branch run for the commit you want. Download the artifact for your OS and extract the outer ZIP. Pick the Unicode archive for multilingual PDFs or compact for a smaller executable with no bundled font. Both contain the same offline examples. The Linux CI build targets Ubuntu 24.04 x86-64. Check the architecture in the archive name before using it.

Verify the archive against its adjacent checksum before extracting it into a new folder. The checksum detects corruption. Verify the source of the build separately.

```powershell
# Windows PowerShell
$file = 'strix-report-x86_64-pc-windows-msvc-unicode.zip'
if ((Get-FileHash $file -Algorithm SHA256).Hash -ne (Get-Content "$file.sha256").Split(' ')[0]) { throw 'Checksum mismatch' }
Expand-Archive $file -DestinationPath report
cd report
.\strix-report.exe summary example.json
```

```sh
# Linux or macOS, from the extracted artifact
set -e
set -- *-unicode.tar.gz
shasum -a 256 -c "$1.sha256"
mkdir report
tar -xzf "$1" -C report
cd report
./strix-report summary example.json
```

The executable can run by itself. Keep the accompanying licenses when redistributing it. No Python environment, app install or credentials are needed for offline use.

To build both archives locally, run `bash reporting/package.sh` from the repository root with the build prerequisites below. Use Git Bash and the MSVC Rust toolchain on Windows. The script extracts each package, checks sample listing, search, summary, ticket preview and encrypted PDF export, then writes archives and SHA-256 files to `reporting/target/dist/`.

## Installed CLI

The wheel and frozen app ship this executable in `strix/bin`. Replace `strix-report` with `strix report` in the examples. The installed `strix ticket` command uses the same Rust preview and submission code. Regenerate previews made with the old Python client before submitting, since the exact JSON bytes and digest can change.

Use `strix report view` for a single offline run. The app's `strix view` command retains browser authentication and account features. The app owns run creation, SDK callbacks and the live coordinator graph. Rust summarizes coverage, aggregates usage and publishes the saved reports.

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

On Linux and macOS use `./strix-report`. Replace `example.json` with a run directory containing `vulnerabilities.json`, a path to a JSON array, or `-` for standard input. Paths with spaces need quotes. A missing file fails. An empty array represents zero recorded findings and says nothing about coverage.

## Browse and search

Run `strix-report view` to open the most recently modified run under `./strix_runs`. Supply a directory or run name to select another. Open the complete private URL printed in the terminal. The viewer listens on IPv4 loopback and reads only that run. Keep the URL private. Press Ctrl+C to stop it before running another command in the same shell. The [viewer guide](viewer/README.md) covers the data files and standalone viewer.

`list [DIRECTORY]` emits JSON summaries of direct child directories with a run.json, newest first by file modification time. `search QUERY [DIRECTORY]` matches names, targets, status and finding IDs, titles, severity, targets, descriptions, CVEs and CWEs without case sensitivity. Results include a matching finding count. Both commands default to ./strix_runs. They stream one finding at a time and reject malformed reports.

## Rebuild a saved report

Run `strix-report export bundle RUN_DIRECTORY -o NEW_DIRECTORY` on a completed snapshot with a vulnerabilities.json array. It writes the array, one Markdown file per finding, a severity and timestamp sorted five-column vulnerabilities.csv index, and findings.html. It copies existing run.json, coverage.json, penetration_test_report.md and findings.sarif verbatim. Check that those files belong to the same snapshot. When SARIF is absent it builds a findings-only version. No transcript or private state directory is included. Report content can still be sensitive.

Use a new directory under a trusted private parent. Only consume it after successful exit. A killed process can leave partial output. IDs must be unique ignoring ASCII case, use 1–160 ASCII letters, digits, hyphens or underscores and avoid reserved device names. The writer retains the index and IDs in memory while streaming finding bodies.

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

For automation, use `strix-report pdf RUN_DIRECTORY --password-stdin -o -` with the password on a private input pipe and encrypted PDF bytes on a separate output pipe. The password and findings cannot share stdin. A PDF of a run with run.json but no findings file treats the missing list as empty. This does not establish coverage.

File output requires a new path. A run directory includes its saved executive report when present. A findings file or stdin produces a findings-only PDF. For WinAnsi text, including most Western European languages and common punctuation, the PDF uses the reader's standard Helvetica family and Courier without embedding font files. The renderer supports heading levels, bold and italic text, nested lists, quotations, rules, code blocks and aligned tables. Long tables repeat headers where space permits. Wide tables use panels of up to six columns. Links and image references print their destinations as text. The renderer never opens them or fetches images. The DejaVu fallback uses regular weight. The default build embeds DejaVu Sans only when the document needs glyphs outside WinAnsi that the font can draw. Unsupported characters appear as Unicode escapes. Use the HTML export for browser font fallback or more complex scripts. Browser Print to PDF produces an unencrypted file. See [font license](DEJAVU-LICENSE.txt).

## Review and submit a ticket

Without a destination, the ticket commands emit only the request body. Adding a destination previews both URL and payload and prints a SHA-256 digest to stderr.

```sh
strix-report github example.json demo-001 --repo acme/private-security
strix-report jira example.json demo-002 --project OPS --site acme.atlassian.net
```

Check the complete preview and tracker visibility. For a deliberate submission, repeat the same command with `--submit DIGEST` using the printed digest. Set `GITHUB_TOKEN` for GitHub.com, or `JIRA_EMAIL` and `JIRA_API_TOKEN` for Jira Cloud. A changed destination or payload requires a new preview. Submission disables redirects and accepts only HTTP 201 with a valid issue receipt. If the outcome is uncertain, check the tracker before retrying.

### Hybrid post-quantum TLS

The Rust ticket client prefers X25519MLKEM768 for TLS 1.3 key exchange and accepts conventional TLS with compatible peers by default. Set `STRIX_REQUIRE_PQC=1` to require that hybrid group for Rust ticket submission. A classical-only server or intercepting proxy will fail in that mode. Certificate validation remains enabled. This setting governs key exchange on the Rust client's connection. It does not change certificate signatures, PDF password encryption, loopback HTTP or the tracker's storage.

The viewer now uses the packaged Rust client for email verification and feedback. It shares the same hybrid key exchange policy as ticket submission and report delivery. All three require HTTPS and reject redirects. The embedded viewer sends only the fields for the selected form through a private, single-use pipe. Both viewers use the same Rust code to reject blank fields, trim whitespace and limit feedback to 5,000 Unicode characters before contacting the service. A malformed verification form returns HTTP 400. A code rejected by the service returns HTTP 403. The client does not inherit Python proxy or CA bundle settings, and failed requests have no Python fallback. The HTTP host keeps session tokens local. Rust supplies the cookie name prefix and attributes for both hosts. Each port has its own cookie. Both hosts reject duplicate session credentials and duplicate bootstrap tokens. Other Strix traffic is outside this policy.

## Output contracts

- **summary** returns four viewer-compatible severity buckets. The low bucket includes unknown and informational records.
- **html** renders a self-contained, printable document. All input is escaped as plain text. There are no scripts, remote styles, images or fonts. Counts appear above findings on screen.
- **markdown** includes evidence, code locations, diffs, dependency information, remediation and revision history. Recorded code is fenced as literal text. Narrative fields retain Markdown. Use HTML for viewing untrusted records.
- **csv** writes seven spreadsheet columns in input order. Potential formulas are prefixed with a single quote. This is a standalone inventory, separate from the run publisher's index of per-finding files.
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

For an executable with no bundled font, add `--no-default-features` to the build and test commands. This removes DejaVu Sans and its parser. Characters outside WinAnsi, including Greek and Cyrillic, become visible Unicode escapes in these compact PDFs. Prefer the default build for multilingual reports.

The native binary is in `reporting/target/release`. The [benchmark harness](../benchmarks/rust-report/README.md) compares five operations with Python and includes generated workloads through 50,000 records.

## Ticket commands

Use `strix-report ticket github REPORT ID --repo OWNER/REPO` or
`strix-report ticket jira REPORT ID --site NAME.atlassian.net --project KEY`
for the same destination-bound preview as `strix ticket`. The application passes
the arguments directly to Rust. The native command requires the destination,
prints a review digest, and submits only with a matching `--submit SHA256`.
Use `--` before positional values that start with a dash. The shorter
`strix-report github` and `strix-report jira` forms still support payload-only output.

## Application report output

The installed `strix report` and `strix ticket` launchers use the reporter’s `public-report` entry point. Rust checks the requested operation before dispatch so internal workers stay private to the host protocol. Rebuild the reporter and app together when changing this protocol.

Rust builds the standalone viewer’s plain-text startup message. The Rust viewer extension prints it and handles the browser callback. For Rich displays, Rust plans table widths, detail fields, account status labels and analytics summaries. The host keeps account identifiers, verification text and metric values local by passing indexes and presence flags. The terminal text extension builds session, workspace, login and whoami displays in process. It shares the worker’s Rust rules for control characters and account layouts. No account fields or labels cross a pipe. The Rich adapter inserts local strings as literal text and escapes control characters. JSON output bypasses the display plan. Activity charts send one flag per time point and keep the counts and dates in the host. Nested details use one batch per displayed record. Rust specifies which fields the host may send for each computed column. Trace arguments, messages and results cross the pipe as a type and length only. The host keeps the original records for JSON output.

The embedded and standalone viewers share Rust response headers, form definitions, relay error codes and a browser event allowlist. Both hosts require a viewer session for all POST requests, including browser events. Rust lists the permitted button identifiers, placements and verification purposes in the analytics browser module. Unknown values are discarded before submission, even when they look like valid identifiers. Keep the list in sync when changing the viewer UI. Only the selected form fields go to the relay. The host supplies the verification storage path. The embedded host reads this policy before binding its socket. Both hosts use the same Rust document selector after checking session and history access. The browser request protocol accepts saved documents only and keeps transcript, history and runtime reads separate. It omits HTTP access lines because the initial URL contains the session token. The analytics encoder accepts exception module and class pairs and emits only the top-level package and class.

For SDK diagnostics the display worker receives header names and type flags. Nested details cross the pipe as anonymous slots and compact JSON byte counts. Rust selects nonempty fields and accounts for escaped names and dropped fields within 16 KiB. The SDK applies the returned slots to local values. Credential-shaped fields such as authorization, cookies and API keys are excluded. These field filters cannot detect secrets embedded in arbitrary prose.

Saved report restoration reads the run metadata and findings in one worker call. Rust validates both before returning either, preserves the numeric spelling of run metadata and rebuilds the summary from saved sections. Corrupt findings leave the in-memory report untouched.

The app sends records to the packaged Rust reporter through private pipes. For terminal reports Rust returns literal text and style names for Rich. The CLI caches the last statistics display and sends only the displayed model names, counters, subscription flag and severity values. Finding details are rendered separately and never enter that cache.

Rust reads saved run summaries in one batch. It orders runs by metadata modification time, then directory name, newest first. Missing or malformed finding arrays give an empty title fallback and zero count in the picker only. Other report exports still validate input. The picker uses a buffer for files up to 4 MiB and streams larger arrays one finding at a time. Rust checks that the local state directory and its agents.json marker are ordinary entries to display resume availability. The listing never reads the marker contents.

The authenticated `strix view [run]` command dispatches before the main application imports. Rust parses the options, selects a direct child of `./strix_runs` by name or latest record modification time, and serves the embedded UI and authenticated API in the same process. Absolute paths, directory traversal and linked run directories are rejected. Rust exchanges the private URL for a per-port session cookie. The Python launcher displays the link, opens the browser, provides relay settings on demand and supplies the telemetry preference and process metadata once. Rust filters and queues permitted viewer events without sending them back through Python. Closing the launcher pipe stops the server. The embedded TUI still uses its own Python HTTP host. Set `STRIX_TELEMETRY=0` to skip importing telemetry on this launch path. Rebuild the matching reporter when upgrading from source.

The terminal backend uses a private `terminal-projection` worker to strip control sequences, limit display fields and encode outgoing JSON. The app selects approval fields, keeps approval decisions local and checks final frame sizes. It batches history rows and caches one small snapshot per controller when no approvals are pending. For collection bootstraps and deltas, the worker encodes complete JSON frames and splits oversized batches at row boundaries. Cursors span all batches in the revision. The app checks the 4 MiB limit again before writing each length-prefixed frame to the socket. Rebuild `strix-report` after updating an editable checkout.

The worker projects control state, encodes its frame and hashes the displayed fields in one request. The digest excludes the revision and ignores object key order. Each connection advances its revision only after a successful write.

The projection worker also compares terminal collections. Event updates use the source cursor and an ordered ID list. A single changed event goes through projection, change detection and framing in one worker request. Larger updates use bounded batches. Agent and finding snapshots use IDs and SHA-256 digests of projected rows with sorted object keys. Rust chooses an incremental update or a full replacement when rows move. The app keeps the compact index for each connection and commits a revision only after all frames have been written. Restarting the worker needs no index recovery.

The first terminal statistics or SDK pricing request starts a private `terminal-stats` worker. Rust uses the same request count to display the startup phase and token statistics. Each changed snapshot is one JSON line, with one flushed line of styled text in response. Pricing queries use a separate message on that pipe. On first lookup or after a worker restart, the app supplies only model names, provider names and the input and output rates from its local LiteLLM catalog. Rust indexes provider-qualified names and suffixes. An ambiguous suffix has to agree on both rates before it can be used. Rust resolves aliases in priority order and sends each matching SDK key only once. The app refreshes the index when the catalog object or its length changes. Replace the catalog object to refresh in-place edits that keep the same size. The worker exits at EOF or application shutdown. A later request starts a replacement if the worker has already exited. Use a matching app and reporter build when setting `STRIX_REPORT_BIN`.

The same worker reconciles billing callbacks. Rust builds the provider journal entry from the usage counters, agent, cache block size and subscription flag. The host validates the reply and journals the original bytes. The response ID stays in the pending charge checkpoint. Subscription entries omit the billable amount while keeping the stream charge available for settlement. Without an active report the worker only tracks the pending charge. A direct charge takes precedence and retires that pending entry. Rust requests a local LiteLLM estimate only when both sources are missing and a model and token counts are available. The host retains opaque checkpoints in memory and resends only the partition for the current response ID. Rust compares full IDs within each partition. The worker returns the updated partition as a separate JSON field only when a charge changes. Otherwise it returns `same` and the host keeps the original bytes. A lost response can be retried once with the same checkpoint, even after worker replacement. Changing runs clears all pending entries. The checkpoints stay out of saved reports.

When restoring saved usage, Rust keeps the original cost baseline and returns one compact journal checkpoint. Per-request history stores six counters per entry. The app reuses its existing public record when Rust can reproduce the serialized input exactly. Changes to pricing or legacy records can produce a replacement record. Rust selects legacy rows that require a LiteLLM price lookup and ignores saved pricing flags. It groups identical model and token histories for lookup, then assigns the result to the original rows. A positive quote confirms that the saved cost is usable. Each agent keeps its own saved cost and complete request history. Live accounting still counts every request. A failed import leaves the previous report state intact.

The private `run-records` worker owns the usage ledger, including request histories, cost allocation, provider cache misses, provider billing details and telemetry deltas. The same accounting response includes elapsed time for the current process. Rust subtracts two host monotonic clock samples, so restoring old reports or adjusting the wall clock cannot change the starting point. Raw clock samples stay out of reports, recovery records and analytics submissions. For a priced SDK snapshot, Rust prepares all nonempty request rows in one exchange. It uses aggregate counts only when no request history exists. The Rust extension calls LiteLLM with those rows in catalog order. Rust sums the successful quotes during ledger replay, so restarting the worker never repeats an SDK quote. Unpriced and subscription snapshots skip SDK quotes. Rust binds the agent ID, display name and model to the normalized counters in one receipt. The host forwards that receipt unchanged alongside the SDK quotes. The unpriced cache includes attribution so identical counts from different agents remain separate. The host keeps a serialized in-memory journal of usage events for recovery. Each request identifies the ledger and its last acknowledged offset. The worker requests a full replay if the process restarts, a different ledger used the pipe or a response went missing. The host sends pending events on reads and after 128 updates. It only acknowledges a successful response and never substitutes a zero charge for a failed calculation. Use a matching build of the reporter and app.

Rust creates the initial on-disk record from the public CLI fields and adds the UTC timestamp and workspace defaults. SDK request and tool timing callbacks send only selected labels and counters. Rust builds the public timing rows, preferring an upstream provider when present. The headless build gate passes only severity labels and the threshold to Rust. Unknown severities fail the gate, and an empty list passes.

Rust periodically replaces accumulated journal entries with a smaller checkpoint. It starts checking at 64 KiB and raises the threshold as the history grows. The checkpoint preserves the original process baseline, prior provider input counts and per-request usage. Its SHA-256 digest includes the previous ledger ID and becomes the next ID. The host checks the digest and the full reply before discarding old entries. If a reply goes missing, the old ID triggers replay even when both offsets happen to be one. Compaction data stays on the private pipe and in memory.

Rust defines the public run metadata fields and resets completion state when a run resumes. The host applies that selection locally so the full configuration stays out of the worker request. MCP connection rosters retain only names, optional provider labels, tool counts and connection health. The same rules apply when saving, restoring or displaying a legacy record. Viewing an older file leaves it unchanged. Rewriting the roster preserves unrelated JSON numbers, including integers larger than 64 bits.

Rust allocates a finding ID and builds its record in one request. Both active and withdrawn IDs reserve their numeric suffix, including legacy case variants. The worker receives only IDs from previous withdrawals. Publication checks the run record for withdrawal history before deciding whether to clear empty JSON and CSV indexes.

Rust normalizes saved findings, prepares revisions and withdrawal records, and renders Markdown, CSV, JSON, executive reports, coverage documents and SARIF. The publication request carries pending journal entries and omits the previous usage snapshot. Rust applies those entries before writing the artifacts and supplies the matching usage snapshot in the publication receipt. The host advances its journal offset only after validating the receipt. Rust checks each SDK snapshot for activity and prepares compact counters, pricing inputs and the next save delay in one exchange. The first update saves immediately. After a publication the minimum interval is the greater of five seconds or twenty times the full publication duration. The host supplies the current monotonic time when no timer is pending. Each ledger caches up to 32 unpriced receipts for repeated requests of at most 4 KiB without an active clock. A pending timer combines updates. An explicit save cancels the timer, and a closed loop cannot block the next save. Without an event loop, deferred updates are included in the next save. If preparation fails twice, the app buffers unpriced receipts and Rust checks their counters during replay. A priced preparation failure propagates before any SDK quote or journal update. The worker uses the same findings for indexes and SARIF, then commits the run record last. A failed secondary artifact produces a warning. Required output failures propagate to the caller. Each file is replaced atomically through a temporary sibling on the destination filesystem. For a withdrawal, the host waits for the persistence callback before requesting Markdown cleanup. Rust checks the withdrawal ID and timestamp in the committed run record and confirms the ID is absent from the findings index, including case variants. If either check fails, the file stays in place and the host logs a warning. A filesystem error during a multi-file update can leave different generations on disk. Public exports still refuse to overwrite existing destinations.

The app provides records and selects the run directory. It owns persistence callbacks, SDK event collection, LiteLLM estimates, model calls for ambiguous duplicates, login and the embedded TUI. The Rust worker compares dependency identities, selects and limits comparison fields, prepares the model prompt and validates duplicate decisions against the original report IDs captured before the model call. Offline viewing and exports run without Python.

The app requires a matching bundled build of `strix-report` or an absolute `STRIX_REPORT_BIN` override. Its private `run-records` worker reads and replaces `run.json`. Missing files start empty. On each save Rust compares generated finding Markdown with the files on disk in 8 KiB chunks. It leaves identical files untouched and replaces missing or different pages, including manual edits to generated pages. This also works after a worker restart. Rust restores both saved files in one request and streams the normalized usage directly into the response alongside a compact recovery checkpoint. Missing timestamps, sections and indexes leave the corresponding host values intact. An explicit empty findings array clears the old list. The host validates the frame before adopting the checkpoint. If legacy charges need SDK estimates, Rust sends only the model and token counts needed for pricing. On retry it checks the digest of the saved inputs before applying the estimates. Duplicate top-level usage keys fail restoration before any state changes. Reads reject symlinks and other nonregular files. Writes require a JSON object with finite numbers. The worker resolves SARIF provenance for single-repository records with optional local Git metadata. Without a Git executable or a clone, the repository URI still appears. It also quotes object CSV rows and protects spreadsheet formula prefixes.

Rust finalizes the four executive sections, completion status and end time together. The writer uses `run.json`'s structured `scan_results` for the executive file. Assigning display text to `final_scan_result` alone does not publish a report. The private worker caches Git attribution for the most recent run. A new run, changed repository selection, new start time or worker restart causes a fresh lookup.

The live summary and saved report share the Rust vocabulary in `src/coverage_phrases.json`. Python supplies installed risk skill names. New names fall back to matching their own words. The live summary receives agent names and skills plus each row’s surface, risk area and outcome. It returns counts, unresolved surfaces and gaps without reading the saved graph.

For saved coverage, the host sends ledger entries, the exit reason and the installed risk skill names in the publication request. Rust reads the roster from a regular `.state/agents.json` file under a regular state directory. The roster stays in the worker. Only the recorded agents' IDs, names, status, tasks, string-valued skills and root flags reach `coverage.json`. The worker matches ledger language against the vocabulary and uses the same coverage document for SARIF. Missing snapshots yield an empty roster. An unreadable snapshot produces a warning and leaves ledger entries available. The worker counts findings from the validated index, including unchanged Markdown pages.

The full SARIF serializer preserves rule indexes, fingerprints, coverage notices, repository provenance and suggested fixes from the supplied records. Its compatibility fixture in `src/sarif/parity.json` was generated with the Python writer at `b1f6875a`. This differs from the streaming findings-only export above. Explicit fence languages are retained. Untagged code uses plain text without language detection.

## Authenticated viewer integration

For source checkouts, run `cargo build --release --locked --manifest-path reporting/Cargo.toml` and set `STRIX_REPORT_BIN` to the absolute path of that trusted build. By default, the viewer checks the bundled executable first and then the folder containing its Python interpreter. The viewer never searches PATH for it. One Rust process per viewer serves history, finding pages, the legacy findings array, run metadata, the executive report and a minimal runtime status check. Approval controls remain read-only unless the saved run record explicitly reports a running session. A locked history request counts regular run records without reading their contents. Session and history checks run before conditional responses. The TUI uses a dedicated private-history process with separate pipes. The standalone authenticated server calls the same Rust reader directly. After checking access, the reader replays the saved transcript and appends settled approval messages in one response. Its ETag covers both the saved transcript inputs and the private log. A matching request skips replay. Report readers, exports and the standalone transcript reader never receive that log.

The history worker keeps the existing JSONL files in ~/.strix/approval-history, keyed by the SHA-256 prefix of the resolved run path. It ignores malformed rows and returns only the agent ID, message, timestamp and optional summary. It rejects symlinks and, on Unix, multiply linked files or files with group or other access. A missing log is empty. An unavailable worker or unsafe file makes the authenticated transcript unavailable. Install the matching reporter alongside the app even when overriding transcript replay.

Both viewers use the same Rust page cache. Validators distinguish the run, selection, page and artifact. Small report files up to 64 KiB also use a content digest to distinguish writes within one timestamp. Publish larger arrays by atomic replacement. The reader exits when the viewer closes. Use matching app and reporter versions.

Rust validates successful verification replies and atomically stores the email, token, expiry and relay in `~/.strix/viewer-auth.json` with owner-only permissions on Unix. Only the email and verification status cross back to the browser host. The private state worker rereads the record for each check. Missing, malformed or expired verification fails closed. Legacy records with a valid expiry continue to unlock local history. Since they lack the issuing relay, email delivery requires a fresh verification. Changing the configured relay also requires verification before sending.

The authenticated viewer checks the browser session, machine verification and run selection before calling the Rust delivery code directly. The TUI host uses the private delivery command. The verification file path, configured HTTPS relay URL and hybrid TLS policy come from the host. Rust reads the token locally and accepts it for delivery only while it is valid and the configured relay matches the one that issued it. Rust checks the run's terminal status and end time, generates a random password, encrypts the PDF and submits the attachment with its filename, run name, target and token. Only the authorized session receives the password. The standalone offline viewer never initiates delivery.

The native relay requires a trusted HTTPS endpoint and rejects redirects. It uses the Rust ticket client's TLS policy, including `STRIX_REQUIRE_PQC=1`. The child process does not inherit proxy settings or Python CA bundle overrides. A network failure can leave delivery uncertain. Check the mailbox before retrying. No Python retry follows a native failure. The viewer requires the native executable for report delivery, finding pages and transcript replay.

The separate `STRIX_TRANSCRIPT_BIN` setting overrides native replay only. Its output must be a single-line JSON object containing only the agents and events arrays. Only the private worker adds approval history. Replay returns an error if the reader is absent, fails or times out. The Rust reader opens the saved SQLite history read-only, including committed WAL entries. Treat transcript output as private. It may contain messages, arguments, results and images.

```sh
export STRIX_REPORT_BIN="$PWD/reporting/target/release/strix-report"
uv run pytest tests/test_native_transcript.py tests/test_native_pdf.py tests/test_native_report_cli.py
```

### Local device identity

Cloud login and stored-session workspace switching use a matching local `strix-report` build to maintain `~/.strix/cli-identity.json`. The helper receives the storage directory and optional device label on stdin. It preserves existing installation IDs and uses a random UUID for new installations. The default label contains the operating system and an ID prefix. It never needs the machine name, platform token or account data.

A sibling `.cli-identity.lock` serializes concurrent initialization. The lock file remains after the helper exits. Identity files are atomically replaced on change with owner-only permissions on Unix. The helper rejects symlink identity files and control characters remaining after whitespace normalization.

## CLI update notices

The offline `update-metadata` worker reads the cache once per notice. It compares numeric versions, honors skipped releases, identifies the installation method and returns either a terminal notice or an interactive prompt. A leading `v` and surrounding whitespace are ignored for display and skip matching. Invalid versions produce no notice.

Python checks for CI, opt-out and terminal availability before requesting a notice. It owns the prompt, user consent and installation. The separate download worker stages verified releases and cannot trigger an installation through the notice protocol.

## Report package tests

The standalone executable owns durable records and accounting. The Rust crate in `../strix/report` exposes the application API through PyO3, retains the in-process recovery journal and calls the host SDK and event loop. The installed extension needs CPython 3.12 or newer. The standalone executable has no CPython dependency.

From the repository root on Linux or macOS, build both components before running the binding tests. The tests use the installed extension and the matching worker. Python integration tests exercise their callers.

```sh
uv sync --frozen --reinstall-package strix-agent
cargo build --locked --manifest-path reporting/Cargo.toml
export STRIX_REPORT_BIN="$PWD/reporting/target/debug/strix-report"
export PYO3_PYTHON="$PWD/.venv/bin/python"
export PYTHONPATH="$PWD:$("$PYO3_PYTHON" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
export STRIX_TELEMETRY=0 LITELLM_LOCAL_MODEL_COST_MAP=True
cargo test --locked --manifest-path strix/report/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/viewer/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/render/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/arguments/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/payment_proxy/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/auth_cli/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/platform_cli/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/billing/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/session/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/cloud/workspaces/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/tui/approval_history/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/resume_picker/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/viewer/native/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/tui/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/tui/backend/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/tui/live_view/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/core/paths/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/utils/resource_paths/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/utils/local_policy/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/config/loader/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/config/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path strix/interface/terminal_text/Cargo.toml -- --test-threads=1
cargo test --locked --manifest-path reporting/Cargo.toml
uv run --frozen pytest
```

On Windows use `.venv\Scripts\python.exe`, add the interpreter directory containing `python3.dll` to `PATH`, separate `PYTHONPATH` entries with `;` and append `.exe` to the worker path.
