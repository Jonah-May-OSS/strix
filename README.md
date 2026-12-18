# Strix

Strix is an open-source security assessment application. This [community fork](https://github.com/Jonah-May-OSS/strix) of [usestrix/strix](https://github.com/usestrix/strix) adds a standalone Rust tool for reviewing saved findings, exporting reports and preparing GitHub or Jira issues. It also moves frequently used terminal features into Rust.

**Only use Strix on systems you own or have explicit permission to test.** Saved runs can contain credentials, private source code and sensitive findings. Keep them in a private directory.

[Portable downloads](https://github.com/Jonah-May-OSS/strix/actions/workflows/portable-reports.yml) · [Report guide](reporting/README.md) · [Benchmarks](benchmarks/rust-report/README.md) · [Contributing](CONTRIBUTING.md)

## Choose an installation

| What you need | What to install |
| --- | --- |
| Review saved runs, generate exports or preview issues | The [portable Rust package](reporting/README.md#portable-packages). No Python, Docker, model account or API key is needed for offline use. |
| Use the full CLI, interactive terminal or authenticated viewer | [Build this fork from source](#build-this-fork). The CLI includes the reporter through `strix report`. |
| Use the original hosted service or upstream release | See the [upstream documentation](https://docs.strix.ai/). The upstream installer and PyPI package may differ from this fork. |

The full CLI still checks upstream GitHub releases for binary updates and PyPI for package updates. To stay on this fork, set `STRIX_NO_UPDATE_CHECK=1` and rebuild from source. Binary updates require a published SHA-256 digest matching the download. The isolated downloader prefers hybrid TLS and requires it with `STRIX_REQUIRE_PQC=1`. With a custom HTTPS proxy or CA bundle configured, use a manual update.

### Try the portable reporter

Choose a trusted `main` build in [Portable reports](https://github.com/Jonah-May-OSS/strix/actions/workflows/portable-reports.yml). Download the artifact for your OS, extract the outer ZIP, then [verify and unpack the inner archive](reporting/README.md#portable-packages). Choose **Unicode** for multilingual PDFs. **Compact** omits the embedded font and prints unsupported characters as Unicode escapes.

From the extracted directory, try the included fictional inventory review. On Windows, replace `./strix-report` with `.\strix-report.exe`.

```sh
./strix-report summary example.json
./strix-report search retention strix_runs
./strix-report html example.json -o findings.html
./strix-report view strix_runs/example
```

The sample contains one medium and one low finding. The viewer prints a private loopback URL. Keep the full URL confidential and press Ctrl+C to stop the server.

### Native helpers

Use a reporter built from the same commit as the Python package. The CLI uses private pipes for update checks, diagnostics, and wallet responses. Wallet clients only reach a short-lived listener on loopback. The Python host retains the Strix API token and sends only the approved request body to the configured billing endpoint. Client output alone cannot confirm a payment.

## Work with saved runs

The application stores runs under `strix_runs/<run-name>/`. A run's `run.json` contains status and timing information. Check it before interpreting an empty findings list. An interrupted run can also have zero findings.

| Task | Installed CLI |
| --- | --- |
| List local runs | `strix report list` |
| Search saved findings | `strix report search retention strix_runs` |
| Open one run offline | `strix report view strix_runs/example` |
| Open the app viewer with history and authentication | `strix view` |
| Rebuild a bundle in a new directory | `strix report export bundle strix_runs/example -o saved-report` |

For the portable executable, replace `strix report` with `./strix-report`. Exports include HTML, Markdown, CSV, JSON, SARIF and [encrypted PDF](reporting/README.md#encrypted-export). The [bundle guide](reporting/README.md#rebuild-a-saved-report) explains which files are copied and which are regenerated.

### Preview GitHub and Jira issues

Use an exact finding ID. These examples run from the portable package and produce local previews without credentials.

```sh
./strix-report ticket github example.json demo-001 --repo acme/private-security
./strix-report ticket jira example.json demo-002 --site acme.atlassian.net --project SEC --issue-type Task
```

Review the destination, visibility and full text. Free-text fields can contain secrets. Submission requires credentials and an explicit `--submit` with the preview digest. If a request times out, check the tracker before retrying to avoid duplicates. See [authentication and submission](reporting/README.md#review-and-submit-a-ticket).

## Build this fork

Use Python 3.12 or newer, uv, stable Rust with Cargo, a C toolchain for SQLite and AWS-LC, and Go 1.24 or newer for the terminal UI. Run these commands from the repository root. The sample uses only local data.

```sh
uv sync
cargo build --release --locked --manifest-path reporting/Cargo.toml --target-dir reporting/target
export STRIX_REPORT_BIN="$PWD/reporting/target/release/strix-report"
uv run strix report summary reporting/example.json
```

The editable install compiles the Rust extensions in `strix/report`, `strix/telemetry`, `strix/interface`, `strix/interface/viewer`, `strix/interface/cloud/render`, `strix/interface/cloud/arguments`, `strix/interface/cloud/payment_proxy` and `strix/interface/terminal_text`. After changing the bindings, run `uv sync --frozen --reinstall-package strix-agent` to rebuild them. See the [report package tests](reporting/README.md#report-package-tests) for verification commands.

On Windows, run the same build commands in a developer shell and replace the `export` line with the following PowerShell command.

```powershell
$env:STRIX_REPORT_BIN = (Resolve-Path reporting/target/release/strix-report.exe).Path
```

Use an absolute path to a trusted build. Editable installs use this setting to locate the binary. The [wheel build](scripts/tui_sidecar_hook.py) bundles both native executables.

### Terminal features

- **Shell completion** — Run `strix completions bash`, `strix completions zsh` or `strix completions fish` to print the shell integration. Candidate selection is local.
- **Saved-run picker** — In an interactive terminal, `strix --resume` opens the picker. Type to filter by name, title, target or status. Use arrows, Page Up, Page Down, Home or End to move. Escape clears a search, then cancels. Enter resumes the highlighted run if saved state is available.

The terminal and web viewer share a read-only Rust transcript reader. The terminal keeps the most recent 10,000 events. Open the web viewer to read the full saved transcript.

## Development and tests

| Component | Responsibility |
| --- | --- |
| [Rust](reporting/src/) | Viewer sessions, reporting and accounting, cloud report summaries, settings persistence, link validation, telemetry delivery, diagnostic formatting, the loopback wallet listener, release checks and verification, completions and saved transcript replay |
| [Python](strix/) | Application lifecycle, authentication, run state and integration with native tools |
| [Go](strix/interface/tui/) | Full-screen terminal interface |

Build the reporter from the same checkout as the Python package. The app uses
it for private settings and authentication file writes as well as reporting.
Only point `STRIX_REPORT_BIN` at a trusted executable. The app passes private data
through standard input and keeps it out of process arguments.

After building the native binary and setting `STRIX_REPORT_BIN`, run the checks below.

```sh
cargo test --locked --manifest-path reporting/Cargo.toml
cargo test --locked --manifest-path reporting/Cargo.toml --no-default-features
cargo test --locked --manifest-path reporting/viewer/Cargo.toml
cargo test --locked --manifest-path reporting/transcript/Cargo.toml
uv run pytest
```

After changing the cloud command schema, run `uv run python -m tests.test_completions` to refresh the embedded table. CI checks it against the Python schema.

See the [offline benchmarks](benchmarks/rust-report/README.md) for reproducible test data, CPU timings and peak memory measurements. Those measurements cover individual reporting commands. The full application has different resource requirements.

## Project and license

Use the [fork issue tracker](https://github.com/Jonah-May-OSS/strix/issues) for fork-specific bugs. Remove sensitive details before posting. For upstream features, see the [CLI reference](docs/usage/cli.mdx), [viewer guide](docs/usage/viewer.mdx) and [upstream project](https://github.com/usestrix/strix).

Strix is licensed under [Apache 2.0](LICENSE). The Unicode build includes [DejaVu Sans](reporting/DEJAVU-LICENSE.txt).
