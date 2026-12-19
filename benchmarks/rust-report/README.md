# Offline reporting benchmark

The [standalone Rust reporter](../../reporting/README.md) reads a local JSON array and writes to stdout. All benchmark commands operate offline. Ticket comparisons use preview mode only.

## Reproduce on Linux x86-64

Use a Python 3.12+ environment with this checkout's development dependencies, a C compiler, Cargo, and the native GNU Rust target. Run from the repository root.

```sh
uv sync --group benchmark
. .venv/bin/activate
b=benchmarks/rust-report
mkdir -p "$b/target/baseline"
git archive 39eda160859e2cc8fb8d42d581a1a7a72a2bb941 strix | tar -x -C "$b/target/baseline"
export PYTHONPATH="$PWD"
export STRIX_TELEMETRY=0
export LITELLM_LOCAL_MODEL_COST_MAP=True
cargo build --locked --release --manifest-path reporting/Cargo.toml
mkdir -p "$b/target"
cp reporting/target/release/strix-report "$b/target/report-bench"
export STRIX_REPORT_BIN="$PWD/$b/target/report-bench"
cc -O2 -Wall -Wextra "$b/measure.c" -o "$b/target/measure"
cargo build --locked --release --manifest-path reporting/Cargo.toml --example report-bench
driver=reporting/target/release/examples/report-bench
"$driver" fixtures
"$driver" display > "$b/target/display.json"
"$driver" accounting > "$b/target/accounting.json"
"$driver" pages > "$b/target/pages.csv"
"$driver" bundle > "$b/target/bundle.csv"
"$driver" pdf > "$b/target/pdf.csv"
"$driver" compare > "$b/target/results.csv"
```

The executable accepts `summary FILE`, `json FILE`, `markdown FILE`, `github FILE ID` and `jira FILE ID --project DEMO`. For example, run `benchmarks/rust-report/target/report-bench summary benchmarks/rust-report/target/report-1000.json`. Ticket output is only the request body. The benchmark selects the DEMO project and Task type. Always check the exit code before using output. A malformed input can leave partial streamed output.

## What the comparison covers

The Rust fixture generator reproduces the original Python report writer fixture byte for byte and expands it to 1, 1,000 and 50,000 records, varying Unicode text, severity, dependency metadata and evidence. The largest file is 35,047,013 bytes. These are generated test records. No customer reports were used.

The pages runner starts a fresh Python adapter for each three-read sample. Its timer covers the reader calls, including the native pipe, and excludes interpreter startup. Rust checks the complete three-page results before reporting medians. The bundle and PDF runners use independent Python CSV and PDF readers to verify output.

The Python adapter calls the archived revision's severity counter, Markdown renderer, finding selector and ticket payload builder. JSON round-trip uses the standard library with sorted keys and compact output. Both sides read the full file, including duplicate-ID detection for tickets. The chosen ID is last. SHA-256 hashes of stdout must agree before timing each pair. Additional checks exercise invalid input, duplicate and missing IDs, empty arrays, UTF-8 BOM and Unicode.

Five fresh processes per cell alternate execution order after the correctness pass. The launcher measures elapsed time from fork through exit, user plus system CPU time and peak RSS via Linux wait4. Stdout goes to /dev/null for timing. Files were warm in a temporary filesystem. Container startup, network requests and storage latency are excluded. CPU readings of zero for tiny operations mean the process ran below the accounting resolution. Peak RSS is process memory, excluding container and filesystem cache costs.

Rust streams records and holds at most a record plus bounded I/O buffers and the selected ticket. Python loads the complete array. This comparison measures two implementations and their import costs. It does not isolate the effect of the language. Large individual fields still increase memory use.

Markdown covers ordinary text findings and dependency metadata. The original benchmark omitted rich evidence and revision history. These now have separate Rust integration tests. Arbitrary Unicode normalization, unusual numeric representations and malformed field types outside these fixtures can differ. The payloads are unsuitable as substitutes for reviewed production submissions.

## Application writer handoff

The [application writer trial](artifact-bridge.csv) uses the pinned Python revision above, the current Python caller with the Rust writer, and the standalone Rust bundle command. The application paths read the fixture in Python and publish the finding files. The standalone bundle also emits HTML and findings-only SARIF. All three matched for each Markdown file, the parsed CSV rows and the parsed JSON on these fixtures.

On Linux x86-64 with warm tmpfs and five fresh processes per median, the 1,000-record application write went from 785.5 ms to 213.6 ms. Reported peak RSS went from 52.8 MiB to 21.9 MiB. Linux wait4 reports a process high-water mark and does not sum the simultaneous memory of the Python parent and Rust child. The trial excludes live data collection, the full SARIF serializer and the cost of a running application. The new handoff uses an extra process per batch. Results include cold Python imports and do not predict repeated writes in a warm session.

## Saved-report cutover

The [encrypted PDF run](cutover-pdf.csv) compares the archived Python renderer at `39eda160` with the Rust build using Helvetica and Helvetica-Bold. On Linux x86-64, the 100-record median fell from 723.8 ms to 19.6 ms and peak RSS fell from 47.7 MiB to 5.2 MiB. The PDF grew from 37,853 to 56,255 bytes. These five-run medians include process startup and encryption. The fixtures check password handling and title extraction. They do not measure visual fidelity. The viewer and streaming trials matched all three page selections and all 15 output pairs respectively.

## Unified release measurements

Linux x86-64, Rust 1.100.0 GNU release, Python 3.12.16, isolated container with networking disabled, warm tmpfs and five fresh processes per median. Python loaded this checkout from source with bytecode writes disabled. The benchmark executable was 9,645,048 bytes including the viewer, PDF font, SQLite and TLS. The later snapshot and history bridge brings the Linux executable to 9,657,656 bytes. These are process measurements. They include import and startup costs and exclude a running viewer, email delivery and network activity.

| Workload | Python ms | Rust ms | Python peak MiB | Rust peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Saved writer, 1,000 | 1,363.9 | 45.6 | 52.7 | 4.6 |
| Encrypted PDF, 100 | 1,039.0 | 23.9 | 46.8 | 5.2 |
| Summary, 50,000 | 512.2 | 99.9 | 158.4 | 3.8 |
| JSON, 50,000 | 741.9 | 277.7 | 192.3 | 3.9 |
| Markdown, 50,000 | 1,254.8 | 249.7 | 158.4 | 4.0 |
| GitHub preview, 50,000 | 441.4 | 97.7 | 163.6 | 3.8 |
| Jira preview, 50,000 | 451.8 | 103.1 | 163.7 | 3.9 |

The earlier [viewer data comparison](pages.csv) timed the same authenticated viewer data reader on 50,000 records with and without its native process. It checks equality of the first and second pages and selected detail, including the Python pipe and JSON decoding costs at that revision. The current benchmark decodes the native response only after timing to check parity. Median first-page latency fell from 372.4 ms to 52.1 ms. Selected detail fell from 4.47 ms to 1.19 ms. The next cached page rose from 0.55 ms to 1.00 ms. These timings exclude HTTP and browser rendering.

All 15 pairs in [the streaming comparison](unified.csv) matched byte for byte. The [saved writer comparison](bundle.csv) checks parsed JSON and CSV and compares each Markdown file byte for byte against Python's write_vulnerabilities. Rust also emits HTML and findings-only SARIF in this trial. Python uses atomic per-file replacement. The Rust bundle writes into a newly created directory. This measures a fresh export only.

The [PDF comparison](pdf.csv) uses ReportLab from the benchmark dependency group. Each renderer reads the same synthetic records and encrypts its own layout. Before timing, pypdf verifies wrong-password rejection, correct-password access and every title. The 100-record Rust PDF dropped from 445,766 bytes at commit 513458f0 to 55,566 bytes using standard Helvetica. Python produced 37,853 bytes. The single-record PDFs measured 1,746 bytes in Rust and 4,884 bytes in Python. Encryption and compression can vary output size slightly between runs. The fixture fits WinAnsi. A default-build report with Greek or Cyrillic still embeds DejaVu Sans. The optional compact Linux build weighs 8,831,576 bytes and emits Unicode escapes for characters outside WinAnsi. Layout, pagination and typography differ. These checks do not establish complete visual or field parity.

## Historical static image trial

Run `"$driver" stage` with a fresh `$b/target/images` path to stage only the archived summary, JSON and ticket preview dependencies, the reference adapter and the binary. Markdown requires the full development environment. Run `cargo test --locked --manifest-path reporting/Cargo.toml --example report-bench` to verify fixture digests and measurement parsing.

The original scratch image recipe in this folder requires the historical static build. The current GNU executable needs a glibc runtime.

Historical trial at `026d76f3` on Linux amd64 using Rust 1.100.0, static musl release, Python 3.12.16 with compiled project bytecode, and the Python reporting code at `6d01a305`. All 15 paired outputs matched. See [results.csv](results.csv) for the complete timing, CPU, memory and throughput measurements.

| 50,000 records | Python ms | Rust ms | Speedup | Python peak MiB | Rust peak MiB | Rust rows/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| summary | 867.4 | 150.2 | 5.78x | 158.3 | 0.625 | 332,929 |
| json | 919.7 | 784.0 | 1.17x | 192.3 | 0.625 | 63,773 |
| markdown | 1326.9 | 871.7 | 1.52x | 158.3 | 0.625 | 57,359 |
| github | 540.3 | 129.3 | 4.18x | 162.7 | 0.625 | 386,647 |
| jira | 474.8 | 133.9 | 3.55x | 162.6 | 0.625 | 373,544 |

Docker reported 304 kB compressed content for Rust and 17 MB for Python. The static binary was 596,512 bytes. Both packaged images passed summary and GitHub payload smoke checks. These sizes cover only the offline tools.


## Ticket command startup on Windows x64

Median wall time in milliseconds for 15 fresh processes after one warmup per command.
The test alternated launch order, used one release reporter and the same Python
interpreter, and ran offline with no provider credentials. The previous launcher
came from `4f5d79f3`. All three invocations produced identical preview digests per provider.

| Preview | Previous Python launcher | Updated launcher | Direct Rust command |
| --- | ---: | ---: | ---: |
| GitHub | 150.69 | 113.17 | 6.88 |
| Jira | 154.42 | 113.77 | 7.18 |

Run `python -m strix.interface.entrypoint ticket` or `strix-report ticket` with
`github reporting/example.json demo-001 --repo org/demo` or
`jira reporting/example.json demo-001 --site demo.atlassian.net --project SEC --issue-type Bug`.
Set `STRIX_REPORT_BIN` to the absolute path of the release executable for both Python launchers.
These numbers include startup and preview generation only. No request was submitted.


## Viewer server import on Windows x64

The median time to import the local viewer server went from 492.8 ms at 53296f90
to 137.5 ms with the Rust relay client. Median peak process working set at the
end of import went from 45.2 MiB to 26.7 MiB. Each revision ran in a fresh
interpreter nine times after one warmup, alternating revision order. Time
`from strix.interface.viewer import server` with `time.perf_counter()` and query
`GetProcessMemoryInfo` immediately afterwards. The new import leaves Requests
and the configuration loader unloaded. Configuration loads on the first relay
request. These measurements exclude the Rust child, network activity and
subsequent viewer use.

## Authenticated findings pages on Windows x64

A loopback HTTP test compared 5824e3bf with the shared Rust page cache. It used
1,000 synthetic high-severity findings with 32 KiB descriptions, page 2, and
selected ID 65. Each cell is the median of three 40-request medians after a
warmup. Runs alternated launch order and opened a fresh HTTP connection for
each request. The JSON content hashes matched after normalization.

| Request | Previous | Rust page cache |
| --- | ---: | ---: |
| List | 2.704 ms | 2.214 ms |
| Selected detail | 2.545 ms | 2.260 ms |
| Unchanged (HTTP 304) | 1.228 ms | 1.502 ms |

An unchanged request now crosses the local pipe to check its validator. The
native process skips page rendering on a match. The additional round trip
cost 0.274 ms in this test.

## Authenticated run and report reads on Windows x64

The loopback HTTP test compared 8e36aee3 with a persistent Rust reader for
run metadata and executive reports. It used a completed run with no agent graph
and a 32 KiB Markdown report. Each value is the median of three 40-request
medians after warmup. Every request opened a new connection. The test alternated
revision order and compared normalized JSON hashes, which matched for both
artifacts. Unchanged requests returned HTTP 304 with no body.

| Request | Previous | Shared Rust reader |
| --- | ---: | ---: |
| Run metadata with viewer fields | 7.934 ms | 2.101 ms |
| Executive report | 7.429 ms | 2.010 ms |
| Unchanged executive report | 1.235 ms | 1.768 ms |

The shared reader avoids launching an executable for a full response. Checking
an unchanged report now adds a local pipe round trip and a digest for small
files, costing 0.533 ms here.


## Consolidated saved-report benchmark on Windows x64

The comparison uses db80c519 as the baseline. Both versions used the same
Python interpreter and their own release binary. Each row is the median of
three alternating runs after warmup. The viewer used fresh loopback connections
and 20 requests per run. The artifact writer used five calls per run. Fixtures
contained 100 synthetic findings with 256-byte descriptions. The history test
used one verified fixture run and the transcript fixture had no chat events.
Normalized viewer response hashes matched. The findings JSON and SARIF files
also had matching byte hashes.

| Operation | Previous (ms) | Consolidated (ms) |
| --- | ---: | ---: |
| Verified history | 7.417 | 1.661 |
| Full findings array | 7.693 | 2.362 |
| Empty transcript | 8.167 | 3.116 |
| First publication, 100 findings | 72.242 | 42.163 |
| Forced rewrite of all 100 Markdown files | 74.004 | 101.561 |
| Incremental publication, no Markdown changes | 11.764 | 11.065 |
| SARIF publication | 10.193 | 10.143 |

Initial publication installs the Markdown directory in one rename. A forced
rewrite still replaces files individually so unrelated files are preserved.
That operation regressed by 27.6 ms in this Windows test. The measurements
exclude scanning, network delivery and browser rendering.

## Streaming export comparison

On Linux x86-64, the 50,000-record fixture produced byte-identical CSV, SARIF and HTML across the three paths below. The baseline is the Unicode release at `c218c772`. The updated Rust exporter borrows strings, escapes directly into the buffered writer and serializes SARIF metadata by reference. The Python 3.15 entry point launches that same updated binary.

| Format | Baseline CPU ms | Updated CPU ms | Wrapper CPU ms | Updated peak KiB | Wrapper peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| CSV | 217.04 | 181.25 | 207.37 | 4,736 | 12,544 |
| SARIF | 226.07 | 183.82 | 206.43 | 4,864 | 12,544 |
| HTML | 299.91 | 235.28 | 262.49 | 4,736 | 12,544 |

Build each revision with the locked release command above and save the executables as `before` and `after`. Set `STRIX_REPORT_BIN` to the absolute path of `after`. For each format, compare SHA-256 of stdout before timing. Run the following commands nine times per format, rotating the starting command each round, and take column medians.

```sh
input="$b/target/report-50000.json"
format=html  # repeat with csv and sarif
"$b/target/measure" ./before "$format" "$input"
"$b/target/measure" ./after "$format" "$input"
"$b/target/measure" python -c 'from strix.interface import main; main()' report "$format" "$input"
```

The launcher reports elapsed seconds, CPU seconds and Linux peak RSS in KiB. For the wrapper, peak RSS is the largest individual process peak recorded by `wait4`. It does not sum simultaneous memory use. Both native versions peaked between 4,736 and 4,864 KiB. The main improvement within Rust was CPU time.

## Saved terminal history

The Windows comparison used a local SQLite database with 50,000 assistant messages from one session. Each message contained its row number and 150 characters of padding. The Go terminal keeps the most recent 10,000 events. After one warmup, the median of five calls to a fresh terminal view's `hydrate_from_run_dir` was 302 ms at `50ea6751` and 120 ms with native replay. The latter includes launching the release binary, transferring the retained events and attaching their live indexes.

Both versions returned the same SHA-256 digest of the retained events serialized with Python's `json.dumps(events, sort_keys=True)`. This measures local history loading only. The full viewer transcript remains uncapped.

### Windows memory measurements

The same fixture was replayed in five fresh Python 3.14 processes per version. A separate observer sampled private bytes using psutil every 4 ms plus sampling overhead, from immediately before hydration until it returned. Each sample summed the Python interpreter and its native child if present. The table shows medians of the per-run observations. Brief spikes can be missed.

| Isolated history reader | Before hydration | Peak during hydration | Peak increase |
| --- | ---: | ---: | ---: |
| Python at `50ea6751` | 290.9 MiB | 349.7 MiB | 58.6 MiB |
| Rust with deferred Python imports | 10.1 MiB | 26.8 MiB | 16.7 MiB |

The Python baseline imported the interactive controller, server and model SDK. The new reader defers those dependencies until live functionality needs them. The full interactive application can still load them. The native child alone peaked at 9.0 MiB, down from 24.0 MiB with the earlier JSON-map event representation. The memory measurements and the uninstrumented wall times above were collected separately.

## Terminal display projection

Windows, release worker, compared with Python at `7e523bc6`. Each value is the median of seven calls after one warm-up, including Python transport and decoding. The worker stayed running.

| Operation | Python | Rust via Python |
| --- | ---: | ---: |
| Snapshot of 5,000 events | 603.748 ms | 99.620 ms |
| Encode a 200-event delta | 26.910 ms | 2.616 ms |
| Repeat an unchanged small state snapshot | 0.013 ms | 0.022 ms |

The controller held 5,000 fixed-timestamp user messages with accented text, a CJK character, ANSI color escapes and 1,000 ASCII filler characters each. The delta contained the first 200 raw events. SHA-256 matched for each result using sorted JSON for snapshots and raw bytes for the delta. The last row measures a cache hit. These timings exclude startup and do not measure memory or changed-state latency.

## Terminal collection framing

Windows release worker. The benchmark alternated the server framing method from `60dc0614` and the native path twice in one Python process, sharing the updated worker and transport. Each cell gives both medians in milliseconds, with 15 calls per round after one warm-up. The input was a bootstrap of numbered rows containing the text from the display benchmark above. Timing ended at capture of the encoded frames, before socket I/O.

| Rows | Python framing | Rust framing |
| ---: | ---: | ---: |
| 5,000 | 102.32 / 104.60 | 79.98 / 84.70 |
| 200 | 3.92 / 4.00 | 2.63 / 2.90 |
| 1 | 0.251 / 0.263 | 0.229 / 0.246 |

Reassembled rows matched by SHA-256 in all three cases. The two paths produced the same frame counts for these samples. Frame boundaries can change for other data because Rust checks the encoded UTF-8 length. Separate-process timings varied widely, including a 78.52 ms baseline for 5,000 rows. These results isolate the framing change and do not establish an end-to-end speedup or memory reduction.

## Terminal collection change detection

Windows, warm release worker. Alternated the server, controller and live view from `b760a093` with the updated versions twice in one Python process, using the same worker. Both rounds are shown. Each controller held 5,000 fixed-timestamp user messages with 1,000 ASCII characters plus a sequence number and the application's generated event IDs. The test captured encoded frames before socket I/O. SHA-256 matched across implementations for the bootstrap and for the full stream after 31 appends.

| Measurement | Previous server | Rust change detection |
| --- | ---: | ---: |
| Initial event delivery, median of 7 after warm-up | 283.07 / 270.01 ms | 161.69 / 143.73 ms |
| Append one event at capacity, median of 30 after warm-up | 0.629 / 0.623 ms | 0.460 / 0.487 ms |
| Retained event collection state after bootstrap | 16,206,367 B | 59,292 / 59,276 B |

The state measurement recursively sums Python `sys.getsizeof` for the server's event collection state, counting each object once. It excludes the live event source, transient buffers and worker memory. It cannot establish a process-wide RAM saving. Initial delivery avoids duplicate projection. The initial Rust implementation at `07e76e9e` took 1.576 ms per append. The revised version sends one request per single event, borrows IDs from the input and reads only the changed suffix of the live event index.

### Agent and finding snapshots

Compared separate projection and indexing requests at `2cee09af` with one combined request per batch. On Windows, a warm release worker ran 16 consecutive updates per case. The table reports medians after discarding the first call. The 40 agents used fixed timestamps. Each of the 1,000 findings had a 1,024-character description. Edits changed the last agent name or finding title. Timing ended before socket I/O. Captured frame hashes matched in each case.

| Snapshot | Separate requests | Combined request |
| --- | ---: | ---: |
| Unchanged agents | 1.082 ms | 0.707 ms |
| One agent edited | 1.445 ms | 0.927 ms |
| Unchanged findings | 23.051 ms | 15.524 ms |
| One finding edited | 24.261 ms | 16.617 ms |

Rust assigns missing finding IDs from the absolute position in the retained snapshot. If an edit moves a row across a pipe batch boundary, its fallback ID stays the same.

### Terminal control state

Compared `a13261b9` with native state framing on Windows using a warm release worker. The server used ten 210-character messages, a Unicode instruction and token usage. Each median covers 100 calls after one warm-up. An edit incremented the token count by one. Timings include Python and worker communication up to frame capture, excluding socket I/O.

| Operation | Separate projection and encoding | Native state frame |
| --- | ---: | ---: |
| Unchanged state | 51.8 µs | 23.2 µs |
| Changed usage | 613.4 µs | 281.5 µs |

Both implementations emitted one initial frame and 101 changed frames. SHA-256 matched for the initial frame and the concatenated stream.

## Local model pricing catalog

Windows release worker, compared with `f9562004` in the same Python interpreter with LiteLLM's local 7,148-entry catalog. No provider calls were made. The resolver comparison used the first 100 qualified names from sorted keys, the first 100 unique sorted last path components, and 100 absent names of the form `unlisted/test-N`. Each row shows the median of seven batches. The worker index stayed warm and the per-query cache was cleared before each resolver batch. The estimate benchmark used the actual usage ledger helper and LiteLLM cost function with a warm name cache, 1,000 input tokens and 200 output tokens for `gpt-4o-mini`.

| Operation | Python | Rust via statistics worker |
| --- | ---: | ---: |
| 100 distinct qualified lookups | 0.055 ms | 24.330 ms |
| 100 bare lookups | 36.757 ms | 24.134 ms |
| 100 absent names | 77.800 ms | 23.898 ms |
| 500 repeated usage estimates | 124.846 ms | 115.023 ms |

The direct lookup path pays for pipe communication on each cache miss. The first standalone resolver request including worker startup and catalog indexing took about 24 ms in a separate run. The first complete estimate took about 26 ms for each implementation. These measurements do not establish a RAM saving. The catalog index shares the process used for terminal statistics.

Candidate order matched Python in both reporting paths for 10,638 inputs each. The sample included all catalog keys and their unique last components, a subset of wrapped and unknown-provider names, and empty and invalid names.

## Usage cost allocation

Compared `LLMUsageLedger.to_record()` at `604bf92d` with the release statistics worker on Windows. Each row is the median of 11 calls after one warm-up, including SDK serialization and pipe traffic. The changed case adds 0.01 to observed cost before each call. Every third agent uses the configured model, the next has a synthetic estimate and the third has no estimate. Manual rates were 2, 8 and 0.4 per million input, output and cached tokens. The automatic case used observed charges without manual rates.

| Rates and agents | Python repeated | Rust repeated | Python changed | Rust changed |
| --- | ---: | ---: | ---: | ---: |
| Manual, 4 | 0.055 ms | 0.039 ms | 0.054 ms | 0.368 ms |
| Manual, 100 | 3.065 ms | 1.065 ms | 2.878 ms | 1.668 ms |
| Manual, 500 | 51.831 ms | 5.280 ms | 51.079 ms | 7.252 ms |
| Automatic, 4 | 0.046 ms | 0.047 ms | 0.046 ms | 0.378 ms |
| Automatic, 100 | 1.112 ms | 1.030 ms | 1.173 ms | 1.757 ms |
| Automatic, 500 | 6.082 ms | 5.252 ms | 6.191 ms | 7.920 ms |

Rust computes the token denominator once for all unpriced agents. The previous manual-rate path recomputed it for each one. Changed automatic-rate reports and small ledgers pay more for worker communication. These samples exclude provider batching and worker startup. Totals, per-agent costs and estimates matched on 240 seeded comparisons covering both rate modes, missing token totals and cached counts above input counts.

### Run record storage across the Python boundary

Windows, release worker, Python baseline from `1bb1d97b`. We alternated the old and new application writers twice in one Python process. Each cell shows the two median times in ms for 21 calls after one warmup. The temporary records contained per-agent token counts, costs, Unicode, escaped strings and a nested 128-character label. All three files matched byte for byte.

| Agents | Bytes | Python write | Rust via pipe write | Python read | Rust via pipe read |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 1,809 | 0.78 / 0.80 | 1.00 / 1.01 | 0.14 / 0.17 | 0.45 / 0.42 |
| 100 | 43,621 | 1.10 / 1.06 | 1.41 / 1.46 | 0.30 / 0.32 | 0.67 / 0.67 |
| 1,000 | 439,296 | 3.28 / 3.71 | 4.81 / 4.65 | 2.32 / 2.36 | 3.27 / 3.12 |

Both operations regressed in this comparison. Timings include Python JSON conversion, transport and native validation. They exclude worker startup. Memory use was not measured.

### Shared writer and SARIF worker

Repeated the same fixtures on Windows with Python 3.14.6. Each time is the median of three fresh process medians, each over 31 warm calls after one warmup. Every run checked exact Python JSON bytes and decoded values. Executive publication used 100 lines of sample Markdown.

| Operation (ms) | Python records (1bb1d97b) | Initial worker (3df2cc44) | Shared writer |
| --- | ---: | ---: | ---: |
| 4 agents write / read | 1.054 / 0.190 | 1.296 / 0.537 | 1.138 / 0.370 |
| 100 agents write / read | 1.465 / 0.525 | 1.913 / 0.925 | 1.663 / 0.741 |
| 1,000 agents write / read | 4.850 / 3.587 | 6.221 / 4.774 | 5.637 / 4.594 |
| Executive publication | 13.174 | 13.102 | 2.248 |
| Python RSS (MiB) | 24.57 | 25.42 | 25.16 |
| Rust child RSS (MiB) | 0 | 6.09 | 6.69 |
| Combined RSS (MiB) | 24.57 | 31.53 | 31.85 |

RSS is the median of process-tree working set snapshots from psutil after record operations and before executive publication. It includes benchmark imports, can count shared pages twice and does not measure peak memory or a full application session. Reusing the worker and its deadline thread improved all measured timings against the initial worker. Record calls still cost more than direct Python I/O, and the resident worker increased combined memory.

### Private terminal history

Compared the Python module at 696f9f48 with the isolated Rust process on Windows, using synthetic entries with 160-character summaries in a temporary private directory. Values are medians of three fresh Python processes, with 31 warm measurements per operation. Replay includes producing the JSON bytes used by the viewer. It excludes HTTP, version checks and the public transcript. The RSS snapshot after replay sums Python and child working sets via psutil and can double-count shared pages.

| Operation | Python | Rust via private pipe |
| --- | ---: | ---: |
| Append | 1.055 ms | 1.401 ms |
| Replay 100 rows | 1.074 ms | 1.277 ms |
| Replay 1,000 rows | 5.972 ms | 3.343 ms |
| Combined RSS | 23.63 MiB | 27.65 MiB |

Large replays benefited from native filtering and direct JSON output. Short operations took longer, and keeping a separate process resident increased memory use.

### Local CLI device identity

Measured the platform CLI adapter on Windows against 84069f31. Each process used a temporary installation directory, created the initial identity, then checked the same instance ID on every read and label change. The table reports medians across three fresh Python processes, each timing 21 calls per operation.

| Operation | Python | One-shot Rust helper |
| --- | ---: | ---: |
| Read existing ID | 1.475 ms | 8.365 ms |
| Change label | 3.958 ms | 9.734 ms |
| Python RSS after calls | 54.59 MiB | 51.45 MiB |
| Remaining children | 0 | 0 |

These infrequent operations pay process startup on each call. The psutil working set snapshot excludes transient child memory and does not establish a peak RAM saving.

### Viewer verification state

Compared the existing Python viewer at 4d80c710 with the release Rust worker on Windows, using a synthetic unexpired local record and no relay calls. Each entry is the median of three fresh Python processes. Each process made 101 warm calls per operation. The status path previously read the record twice to return both fields. The new path returns the verification flag and email from a single read.

| Operation | Python | Rust via private pipe |
| --- | ---: | ---: |
| Status with email | 0.303 ms | 0.290 ms |
| Verification check | 0.153 ms | 0.254 ms |
| Combined RSS | 21.26 MiB | 27.19 MiB |

Status latency was similar, while an individual check added around 0.1 ms. The dedicated worker increased resident memory. RSS sums Python and child working sets via psutil after the checks, so it can double-count shared pages and does not establish peak usage.

### Authenticated viewer startup

Measured the installed entry point with `view --no-open` on Windows using a synthetic completed run, an isolated home directory and `STRIX_TELEMETRY=0` for both versions. Each launch used a fresh Python process and the same release reporter. We alternated the source at dab15d93 and the new implementation six times, discarded each first launch and took the median of the remaining five. Every iteration used the printed URL to obtain a local session cookie and confirmed the expected record from /api/run.

| Metric | Before | Native launch |
| --- | ---: | ---: |
| Process start to viewer URL | 991 ms | 410 ms |
| Combined RSS when URL appeared | 65.65 MiB | 39.42 MiB |

The timing includes the startup path and its imports. It excludes browser rendering and subsequent API requests. RSS sums the Python and child working sets reported by psutil and can double-count shared pages. It is a snapshot, not peak memory. The new path skips loading the main CLI and, with telemetry explicitly disabled, avoids telemetry dependencies. These numbers do not isolate language performance or describe startup with telemetry enabled.

### Authenticated transcript replay

Compared 0c2c1376 and the private snapshot worker on Windows with their respective release binaries. A local HTTP client opened a browser session on loopback and requested a synthetic SQLite transcript of 1,000 messages plus 20 private history entries. We verified the returned counts and HTTP status for full and conditional requests. Results are medians of three alternating fresh runs per version, with 21 warm calls per operation after one warmup.

| Measurement | Previous viewer | Private snapshot |
| --- | ---: | ---: |
| Full response | 8.686 ms | 8.203 ms |
| Unchanged response | 3.286 ms | 2.763 ms |
| Combined RSS after transcript requests | 47.78 MiB | 42.09 MiB |
| Combined RSS after also reading /api/run | 47.81 MiB | 49.12 MiB |

Transcript-only requests now need one worker. Reading run metadata also starts the shared report reader, so the memory benefit depends on which endpoints are used. RSS sums the Python and child working sets via psutil at those points, can double-count shared pages and excludes peak memory.

## Authenticated standalone viewer

On Windows, the standalone HTTP server in Rust was compared to the Python server at `f4ed510a` with its matching release binary. The same Python interpreter launched `strix view --no-open` from a temporary directory with telemetry disabled, a fresh home and a single completed example run. Five alternating pairs were measured after one warm-up pair. The client exchanged the printed URL for the session cookie and checked the returned run name. The polling measurement used 60 authenticated GET requests to `/api/run` per launch after warm-up.

| Median | Python HTTP host | Rust HTTP host |
| --- | ---: | ---: |
| Process start to private URL | 293.0 ms | 97.6 ms |
| Combined working set at URL | 39.34 MiB | 20.60 MiB |
| Combined working set after polling | 39.73 MiB | 20.60 MiB |
| Loopback GET | 3.06 ms | 0.62 ms |

Working set sums the launcher and its children, so shared pages can count twice. The client reused its HTTP connection when supported. These results cover a small saved run and exclude browser rendering, remote relay traffic, live scans and the embedded TUI.

## Report state, accounting and publication

Compared the Python host and its matching release reporter at `f4ed510a` with the native accounting and publication branch on Windows using Python 3.14. Each version ran in a fresh interpreter with a temporary home and telemetry disabled. Working set sums the host and reporter children at the indicated checkpoint. Shared pages can be counted twice and these samples are not peak measurements.

| Median | Earlier build | Native ledger and publisher |
| --- | ---: | ---: |
| Import report state and hydrate a small saved run | 1,939 ms | 309 ms |
| Working set after hydration | 129.86 MiB | 51.23 MiB |
| 2,000 accounting updates and cost reads | 342.56 ms | 288.97 ms |
| Working set after updates | 127.72 MiB | 117.54 MiB |
| Full usage record | 10.45 ms | 4.99 ms |
| Repeat publication of 100 findings | 55.06 ms | 43.99 ms |
| Working set after publication | 144.20 MiB | 136.89 MiB |

The hydration probe ran five alternating pairs. Timing began immediately before importing `ReportState` and ended after loading a one-agent record with a saved estimate and checking its token count. It excludes interpreter creation. The current path defers model SDK imports until SDK events or a legacy pricing lookup needs them. The HTTP client is loaded only when needed. This explains much of the reduction for saved records.

The accounting probe ran three alternating pairs. Run `"$driver" accounting` after the setup above. Rust creates a temporary home, supplies the synthetic records, validates the files and calculates medians. The Python probe imports the SDK, records 2,000 synthetic usage events across 16 IDs, includes one observed charge and provider entry per event, and checks the running cost. It times five warm full snapshots and seven warm publication calls after the initial write. It checks the persisted counts and files. The first Markdown generation is excluded from warm publication timings. No model calls or remote services were used.

The current publication probe passes the live ledger containing all 2,000 events. Earlier publication timings used a prebuilt usage snapshot from Python. Measure both versions with the same workload before comparing save times.

### Provider callback accounting

The current probe includes a local provider billing callback on each of the 2,000 timed iterations. The earlier Windows table used already parsed provider counters and excluded that exchange.

For a matched comparison under WSL Ubuntu, the earlier adapter also called `StreamReceipts.remember` inside the loop and passed its four decoded values to the ledger. The new adapter passes the Rust journal entry directly. Both used the same synthetic usage fields without a response ID. The medians below cover three fresh processes per version with the previous version measured first.

| Measurement | Python assembled entry | Rust assembled entry |
| --- | ---: | ---: |
| Updates and running cost reads | 901.23 ms | 894.31 ms |
| Host and worker RSS after updates | 115.39 MiB | 115.36 MiB |
| Active journal | 136,787 bytes | 136,787 bytes |

The timing difference was smaller than the run-to-run variation. RSS is a sample after the loop. These measurements do not demonstrate a material speed or memory improvement.

### Cache size for unpriced SDK receipts

The Rust receipt includes the agent ID, display name and model. The host must distinguish identical counters from different agents. With one cache entry, rotating through 16 agents forced a new preparation request on every update.

The table shows medians of three paired runs of the accounting probe under WSL Ubuntu. Both configurations used the same release reporter and SDK adapter. Only the per-ledger LRU capacity changed. The probe alternated which size ran first.

| Measurement | 1 entry | 32 entries |
| --- | ---: | ---: |
| 2,000 updates with running cost checks | 839.66 ms | 429.04 ms |
| Combined resident memory after updates | 114.98 MiB | 115.26 MiB |
| Full snapshot | 5.60 ms | 6.74 ms |
| Publication | 22.97 ms | 20.44 ms |
| Reload | 9.40 ms | 10.54 ms |

This comparison isolates cache capacity within the new receipt format. The repeated synthetic inputs favor reuse. Priced requests, requests with a clock sample and payloads larger than 4 KiB bypass the cache. Resident memory includes the Python host and its child processes at the sampling point.

### Restoring saved usage

The driver also records a separate full reload from disk. Each of six calls loads the saved run and all 100 findings, restores the ledger and checks the complete findings and usage records plus the zero process delta. The `reload_ms` field reports the median of the five warm calls. The `reloaded_mib` field samples the combined working set after validation, while the original and restored states are both resident.

The accounting probe restores the same 2,000-request record six times in each fresh process. It verifies the complete public record and the zero process delta, then reports the median of the five warm calls. The table shows medians of three processes per version on Linux under WSL, with the previous adapter and matching reporter measured first. The earlier adapter required a separate record read. Both timings include obtaining the public record.

| Measurement | Previous journal | Rust checkpoint |
| --- | ---: | ---: |
| Warm restore and record read | 12.51 ms | 4.77 ms |
| Retained journal payload | 705,359 bytes | 92,884 bytes |
| Combined resident memory after restore | 140.29 MiB | 133.56 MiB |

The driver reports the serialized recovery journal after the 2,000 updates as `active_journal_bytes` and the checkpoint after restoring the saved record as `journal_bytes`. These counts exclude Python object overhead. The active journal includes entries since the last compaction, so its size also depends on when compaction ran. Resident memory is a sample of the host and its children after the last restore. It includes the SDK and previous publication work. It does not measure peak memory. Rebuild both the release reporter and benchmark driver before running the accounting probe.

## Cached update notification

On Windows, seven alternating fresh Python processes per build read a temporary
update-check.json containing 9.9.9 and checked that get_available_update() returned
it for a simulated 1.0.0 installation. The first warm-up pair was excluded.
The baseline loaded the update and telemetry modules from 74c4f139 with the
same interpreter and dependencies. Telemetry was disabled. No remote lookup
or installation ran.

| Median | Python modules | Native policy with deferred imports |
| --- | ---: | ---: |
| Process launch through exit | 688 ms | 279 ms |
| Sampled CPU time | 453 ms | 203 ms |
| Highest sampled combined working set | 60.05 MiB | 37.44 MiB |
| Host working set after lookup | 54.77 MiB | 32.18 MiB |

The parent sampled the process tree with psutil at approximately 2 ms intervals.
Short-lived children can be missed and shared pages can be counted twice.
These numbers include interpreter initialization, imports and shutdown.
Deferring the HTTP client, settings and template imports contributes to the
difference. This measures an isolated cold lookup, not a full Strix launch.

## Cloud table rendering

Run `"$driver" display` after the setup above. The benchmark group includes psutil. Both probes use the copied reporter by default or the absolute path set in `STRIX_REPORT_BIN`. The probe renders 30 synthetic findings to a Rich console
in memory and checks the table and pagination. It makes no service requests.

Five alternating Windows process pairs compared the rendering modules at
`65d83539` with the native layout worker and deferred imports in the same
Python environment. An external stopwatch timed each Python invocation.

| Median | Earlier Python rendering | Native layout with Rich output |
| --- | ---: | ---: |
| Whole probe including startup and shutdown | 711 ms | 337 ms |
| First table after imports | 8.36 ms | 15.70 ms |
| Subsequent table | 4.96 ms | 5.56 ms |
| Combined working set after rendering | 53.25 MiB | 37.18 MiB |

Deferring the HTTP, session and command modules reduced the offline process
footprint by 30%. A real request still loads its transport. Isolated table
rendering took longer, particularly the first call that starts the worker.
The whole probe includes imports and eleven renders. Each subsequent timing
is the median of ten renders. Working set includes the Python host and all
children, so shared pages may count twice.

The display worker selects columns, checks which selectors need a separate
line and caps detail fields from metadata. For nested previews, Rust selects
fields by index and Rich renders the corresponding values in the host.
Private settings and file writes use their own short-lived processes.

## Embedded viewer assets

Both viewers read the same four embedded files. The Windows x64 wheel built
with Python 3.14.6 measured 9,143,027 bytes. A fresh installation without
Python dependencies returned all four files byte for byte through the bundled
reporter. The removed second copy accounted for 1,066,457 uncompressed bytes.
Encoding those files separately with Python's default ZIP deflate settings
would add approximately 323 KB. That figure excludes any change in the size
of the executable itself.

For the 987,517-byte JavaScript asset, a warm local pipe read on Windows took
a median of 0.16 ms over 30 reads. Returning the MIME type and bytes separately
reduced peak Python allocations during a read from 1,975,847 to 988,487 bytes
(median of three separate tracemalloc samples). These measurements exclude
browser transfer, process startup and the Rust child's memory.

## Live coverage summary

On Windows, the release worker and the Python implementation at `daead52f`
returned equal summaries for the cases below. Each cell is the median of 15
calls in milliseconds after warmup, alternating which implementation went
first. One agent held all installed vulnerability skills. Each synthetic row
used risk area "example", a numbered surface and outcome "no_issue_found".
Both paths included installed skill discovery for nonempty inputs. The
baseline received precomputed outcome counts. The Rust timings include the
Rust extension and pipe round trip.

| Rows | Python | Rust worker |
| ---: | ---: | ---: |
| 0 | 0.001 | 0.102 |
| 10 | 22.725 | 22.229 |
| 1,000 | 82.778 | 26.833 |

These rows leave all classes unmatched, which requires checking the full
ledger. Results may differ when matches occur early. The empty case pays
for one worker exchange.

## Terminal text

On Windows with CPython 3.14, the Python adapter at `f9c1b496` and the release
extension produced identical strings. Timings are median microseconds per call
over seven alternating batches after warmup. The two label tests used 50,000
calls per batch. The session test used 100 renders per batch, including a fresh
100-column Rich console writing to memory, two granted scopes and a ceiling of
three. The baseline reused its worker and cached escape table.

| Operation | Python adapter | Rust extension |
| --- | ---: | ---: |
| Plain ASCII workspace label | 0.496 | 0.105 |
| Arabic text with escape and direction override | 0.591 | 0.548 |
| Session with scope lists | 961.440 | 640.295 |

## Interface display

On Windows with CPython 3.14, the release bindings and the Python adapters
from `d2ebc591` produced identical results for the two examples below. Each
number is the median time per call in microseconds over seven alternating
batches after warmup.

| Operation | Python adapter | Rust extension |
| --- | ---: | ---: |
| Check `https://public.example/path` (1,000 calls per batch) | 10,479.682 | 0.308 |
| Display ten name/ID rows (20 calls per batch) | 1,966.485 | 1,964.300 |

The old URL check started the local policy executable on every call. The
extension uses the same Rust rules in process. The table test used a new
120-column Rich console writing to memory for each call and a warm display
worker. Its timings were effectively unchanged.

## Saved report reader

On Windows with CPython 3.14, a cached first-page request for a saved report
with one finding took 655.06 µs with the Python reader at `365f3fdb` and
617.57 µs with the release Rust binding. These are medians of seven alternating
batches of 100 requests. Both readers shared a warmed viewer-pages pipe so
the worker's validator and response bytes could be compared directly. Both
matched. The timing includes local pipe I/O.

## Cloud argument errors and wallet bridge

On Windows with CPython 3.14, the Python modules at `d34834fc` and the
release Rust bindings produced matching usage errors and receipt bytes.
The figures below are medians of seven alternating batches after warmup.

| Operation | Python | Rust binding |
| --- | ---: | ---: |
| Construct a parser and reject an unknown flag (200 per batch) | 394.59 µs | 399.01 µs |
| Start a loopback bridge, send one local request and close (5 per batch) | 46.08 ms | 43.52 ms |

The bridge used the real local worker with a mocked upstream returning a
fixed JSON response. No wallet client or external payment service was used.
The measurements include process startup and are not estimates of payment
latency.

## Sign-in, billing, session and saved history

These Windows CPython 3.14 microbenchmarks compare the Python modules at
`52869ae1` with release PyO3 extensions. Each value is the median in
microseconds per call over seven alternating batches after warmup. The
harness redirected stdout to a fresh in-memory stream for each call and
compared both the returned values and the printed output.

| Operation | Calls per batch | Python | Rust binding |
| --- | ---: | ---: | ---: |
| Subscription help | 50 | 222.50 | 220.61 |
| Select a workspace by name at login | 500 | 9.05 | 9.11 |
| Describe a five-credit purchase | 2,000 | 0.86 | 1.10 |
| Read empty saved history through a warm worker | 100 | 362.64 | 371.99 |
| Render session JSON for a mocked response | 50 | 402.19 | 411.64 |
| Workspace switch help | 20 | 898.38 | 921.39 |

The measurements cover local adapters only. They do not measure browser
authentication, external API latency or real payments. Most calls were
slightly slower in this run.

### Saved-run picker and viewer status

On Windows with CPython 3.14.6, compare the Python adapters from
`e78c6092` with the release extensions in the same process. Values are
median microseconds per call over seven alternating batches. Each call
captured stdout, and both versions returned the same data.

| Operation | Calls per batch | Python | Rust binding |
| --- | ---: | ---: | ---: |
| List one resumable run and read its summary fields | 100 | 8,305.03 | 8,334.15 |
| Filter a mocked viewer authentication response | 5,000 | 0.98 | 1.70 |

The listing used the same local reporter for both adapters. The status
test excluded worker and network latency. Neither measurement showed a
speedup.

### Terminal transcript and display projection

On Windows with CPython 3.14.6, compare the Python modules from `3bbc3ac8`
and the release bindings. Values are median microseconds per operation over
seven alternating batches of 100 operations. The transcript check compared
the cursor and event IDs. The item check compared complete projected rows.

| Operation | Python | Rust binding |
| --- | ---: | ---: |
| Create a rolling transcript, add 100 user messages and read the last 10 changes | 187.01 | 193.58 |
| Project 100 short chat rows through a warm worker | 531.11 | 552.09 |

Both measurements include Python object creation. The item measurement
also includes serialization and local pipe traffic. Both adapters were
slightly slower in this run.
