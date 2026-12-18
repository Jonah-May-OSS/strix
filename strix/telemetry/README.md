# Optional CLI telemetry

Set STRIX_TELEMETRY=0 before starting Strix to opt out. Telemetry defaults to enabled.
Opting out also skips creation of the first-run marker in ~/.strix/.seen.

The [Python adapter](events.py) reads local settings and projects process state into events.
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
