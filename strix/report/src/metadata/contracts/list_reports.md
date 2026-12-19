List vulnerability reports filed so far in this scan — metadata-first.

**For the orchestrator / root agent.** This is an orchestration tool
for tracking scan-wide coverage and assembling the final report — leaf
/ specialist agents do their own testing and file findings; they should
NOT call this. If you are a subagent, ignore it and focus on your task.

Reports are shared across **every** agent in the scan, so this returns
findings filed by any agent (root or child), not just your own. As the
root agent, use it to track progress, avoid dispatching work on
already-covered ground, reason about attack-chaining across confirmed
findings, and build the ``finish_scan`` executive summary.

By default each entry is compact: ``id``, ``title``, ``severity``,
``cvss``, ``confidence``, ``finding_class``, ``cve`` / ``cwe``,
``target`` / ``endpoint``, ``fix_effort``, ``agent_name`` (who filed it), ``timestamp``,
plus a 280-char ``description_preview``. Entries you filed yourself are
flagged ``by_you: true``. The response also carries
``total_count`` and ``severity_counts`` (counts per severity across all
reports, ignoring filters). Set ``include_details=True`` for full report
bodies (PoC, evidence, remediation, code_locations) — token-expensive;
prefer ``get_report`` to drill into a single finding.

Filters compose (all must match): ``severity`` and ``finding_class``
match exactly, ``target`` is a substring match against target/endpoint,
and ``search`` is a substring match against title/description. Results
are ordered by severity (critical -> info), then report id.

This is read-only — it never files or dedupes anything.

Args:
    severity: Filter to one of ``critical`` / ``high`` / ``medium`` /
        ``low`` / ``info`` / ``none``.
    finding_class: Filter to ``dynamic`` (PoC-backed) or
        ``dependency_cve`` (known-CVE supply-chain).
    target: Substring match against a report's target / endpoint.
    search: Substring match against title and description.
    include_details: When False (default) entries are compact; when
        True full report bodies are returned.
