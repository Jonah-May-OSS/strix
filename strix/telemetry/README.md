# Optional CLI telemetry

Set STRIX_TELEMETRY=0 before starting Strix to opt out. Telemetry defaults to enabled.
Opting out also skips creation of the first-run marker in ~/.strix/.seen.

The [Rust extension](src/events.rs) reads local settings and projects process state into events.
The [Rust reporter](../../reporting/src/analytics.rs) filters fields and sends them to PostHog
and Scarf over HTTPS. A random session ID links events within a process. The services
receive network metadata such as the source IP. Scarf receives fields in the URL query.

* Start events include model, authentication mode, scan mode and type, first-run status,
  interactivity and whether instructions were provided.
* Finding events include severity, CWE and a CVE flag.
* End events include elapsed time, exit reason, severity counts, skill names and process
  usage including provider totals, tokens and costs. Resumed runs exclude earlier usage.
* Errors include phase, category and exception class names. Exception messages stay local.
* PostHog also receives viewer interaction labels and email workflow steps. Email addresses,
  feedback text and steering instructions stay out of analytics.

Events may include OS, architecture, Python and Strix versions. Custom model and skill
names can appear in telemetry. Avoid putting secrets or identifying information in them.

The isolated reporter skips delivery when unavailable or when a configured HTTPS proxy
or Requests CA bundle would be bypassed. It disables redirects, prefers hybrid TLS and
requires hybrid key exchange when STRIX_REQUIRE_PQC=1. Delivery failures are nonfatal.

The standalone viewer reads the telemetry preference at launch. Its Rust worker
queues at most 16 pending events. Events can be dropped when the queue is full
or when the viewer exits. Viewing a report never waits for analytics delivery.

## Building and testing

The editable install builds this PyO3 package alongside `strix/report`. The extension
uses the application's logging registry, task-local context variables and settings.
It loads the delivery transport only when needed.

Follow the [report package setup](../../reporting/README.md#report-package-tests)
to build the matching worker and configure `PYO3_PYTHON`, `PYTHONPATH` and
`STRIX_REPORT_BIN`. Then run these commands from the repository root.

```sh
cargo test --locked --manifest-path strix/telemetry/Cargo.toml -- --test-threads=1
cargo clippy --locked --manifest-path strix/telemetry/Cargo.toml --all-targets -- -D warnings
```

The native tests replace delivery with an in-process recorder before enabling events.
They use temporary directories for run records, logs and the first-run marker.

## Local request diagnostics

The [Rust SDK adapter](../llm/request_log/src/observe.rs) implements the asynchronous
provider hooks. The [Rust dispatcher](src/diagnostics/dispatch.rs) registers
those hooks, tracks attribution with Python context variables and delivers
each event to a snapshot of the registered sinks. A sink that raises an
exception stays subscribed and other sinks still receive the event. The Rust
extension builds the records for [LiteLLM](src/diagnostics/callback.rs) and
[OpenAI](src/diagnostics/sdk.rs). Both use the same [exception handling](src/diagnostics/errors.rs)
and [metadata limits](src/diagnostics/details.rs).

Request and response sizes measure serialized content. The local policy
worker receives header names and the structure and encoded sizes of detail
fields. The extension keeps their values in process and restores the selected
fields before dispatch. Treat request events as sensitive because they can
include provider error messages, request identifiers and filtered headers.

Rust tests cover [callback metadata](tests/callbacks.rs),
[registration and dispatch](tests/dispatch.rs) and
[local metadata limits](tests/diagnostics.rs). The [SDK integration tests](../../tests/test_llm_request_log.py)
cover asynchronous callbacks, streaming, cancellation and sink behavior.

## Local timings

On Windows with CPython 3.14, the following calls produced identical results
with the Python implementation at `8b7e08d6` and the release extension. Values
are median microseconds per call over nine alternating batches of 50,000
calls per implementation. Both measurements exclude import and worker startup.

| Operation | Python | Rust extension |
| --- | ---: | ---: |
| Read analytics context with `STRIX_TELEMETRY=0` | 1.193 | 2.643 |
| Project a runtime error with an explicit value error cause | 0.436 | 0.831 |

Both calls took longer through the extension. Neither measurement involved
network delivery.
