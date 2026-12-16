# Strix offline viewer

Open one saved run on this computer. The executable embeds the web interface, findings index, and SQLite transcript reader. You need a browser. There is no Python, Node, Docker, account, or external service requirement at runtime.

## Start

Extract the archive, open a terminal in the extracted folder, and try the fictional inventory example.

On Windows, use PowerShell.

```powershell
.\strix-viewer.exe .\example
```

On Linux x86-64, use a glibc system compatible with Debian 12.

```sh
./strix-viewer ./example
```

Replace the example path with a saved run directory. Quote paths containing spaces. Open the full private URL printed in the terminal in a browser on the same computer. Keep that link private. The browser removes its token from the address bar and keeps it in session storage for refreshes. Reopen the original link to use another tab. Press Ctrl+C in the terminal to stop the viewer.

## What it reads

- The Overview tab reads `run.json` and `penetration_test_report.md`. A folder containing only `vulnerabilities.json` is treated as a completed report.
- Issues shows severity counts and pages of 50 summaries. A selected issue loads its full record. A change to the JSON file triggers a new index on the next request.
- Agents replays `.state/agents.json` and `.state/agents.db`, including committed WAL entries when available. A changed transcript requires a full replay. Include the saved state when copying a run if you want this tab.
- The viewer polls unfinished runs and stops when the run finishes. Reload a completed report to pick up later edits.

Use a trusted local directory. The server binds to IPv4 loopback on a random port, accepts read-only requests, and requires a session token for report data. It does not enumerate adjacent runs, read private approval history, send telemetry, email reports, or provide live controls. Links in report text may lead to other sites if you open them.

## Build and test from the repository root

Use stable Rust and a C compiler for bundled SQLite. The committed UI assets are included at compile time. After editing frontend sources, run `npm ci` and `npm run build` in `strix/interface/viewer/frontend` before rebuilding Rust.

```sh
cargo test --locked --manifest-path reporting/transcript/Cargo.toml
cargo test --locked --manifest-path reporting/viewer/Cargo.toml
cargo build --release --locked --manifest-path reporting/viewer/Cargo.toml
```

The default output directory is `reporting/viewer/target/release`.
