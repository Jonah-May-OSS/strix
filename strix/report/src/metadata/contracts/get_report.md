Fetch one vulnerability report by its id (e.g. ``vuln-0001``).

Returns the full report body — description, impact, technical analysis,
PoC, evidence, remediation, CVSS breakdown, and any ``code_locations``.
Use ``list_reports`` first to find ids; this is the cheap way to read a
single finding in full without pulling every body.

Read-only.

Args:
    report_id: Report id from ``list_reports`` or a
        ``create_vulnerability_report`` / ``create_dependency_report``
        response (format ``vuln-NNNN``).
