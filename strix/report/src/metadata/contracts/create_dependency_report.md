File a known-CVE dependency (SCA) finding — one report per CVE x package.

Use this instead of ``create_vulnerability_report`` when the finding
is a **known-CVE supply-chain issue**: a vulnerable third-party
package/version identified from a lockfile, manifest, or SBOM. Unlike
a dynamic finding, you do NOT need to trigger the vulnerability with a
live PoC — a verified advisory + the affected installed version is the
evidence.

**When to file**:

- A dependency is pinned to a version covered by a published CVE.
- You have verified the CVE ID and the installed version falls in the
  affected range (use ``web_search`` if unsure).

**When NOT to file**:

- Dynamically-proven vulnerabilities → use
  ``create_vulnerability_report`` (``finding_class`` dynamic).
- Outdated-but-not-vulnerable dependencies with no CVE.
- Re-reporting the same CVE/package already filed.

**Reachability**: do NOT silently downgrade or suppress a finding
because the vulnerable code path is not reached — report it, and record
the verdict of the usage analysis in the structured ``reachability`` +
``reachability_evidence`` fields (see the dependency-cve-scanning skill
for the procedure). The verdict answers one question for this advisory
in this codebase, "does the vulnerable code run here?", and the tool
rejects a report without it or without evidence:

- ``reachable`` — the advisory's vulnerable code executes here:
  application code, or a package it calls on the application's behalf,
  calls the affected function, mode or feature.
- ``not_reachable`` — the package is loaded, but this advisory's
  vulnerable path does not execute here (no caller of the affected API
  after a complete search, a call behind a condition that is false here,
  a parent package that never references the affected API, a mode this
  code never uses, a triggering argument that is a constant here).
- ``not_applicable`` — the advisory does not apply to this codebase:
  nothing the shipped code loads imports the package, it is build or
  test tooling the artifact never runs, the installed copy is a patched
  or unaffected build, or the flaw is specific to a platform this code
  does not run on.

Severity comes from ``contextual_cvss_breakdown`` when you provide one
(computed exactly like a normal finding's ``cvss_breakdown``), otherwise
from ``advisory_cvss``. The reachability level alone never changes the
rating, only prioritization.

**Formatting**: use markdown in text fields (``**bold**``, ``inline
code`` for package/version identifiers, fenced code blocks for
manifest excerpts). No internal paths/tooling/agent references.

Args:
    title: e.g. ``"CVE-2024-1234 in lodash 4.17.20 (prototype pollution)"``.
    description: What the CVE is and why the pinned version is affected.
    target: Affected repository / project / manifest.
    cve: ``CVE-YYYY-NNNNN`` — required and must be verified.
    package_name: Affected package name (e.g. ``lodash``).
    installed_version: The version currently pinned/installed.
    impact: What the CVE enables; business risk in this context.
    remediation_steps: How to fix (usually upgrade to a fixed version).
    assumptions: Exploitability/reachability assumptions & confidence.
    package_ecosystem: e.g. ``npm`` / ``pypi`` / ``maven`` / ``go``.
    fixed_version: First non-vulnerable version, if known.
    cwe: ``CWE-NNN`` (most specific) if certain, else omit.
    advisory_cvss: **Required.** Published advisory base score
        (0.0-10.0) — read it off the advisory (trivy CVSS / NVD / GHSA).
        It is the published reference the finding is rated against and
        rates the finding whenever you give no contextual breakdown, so
        it must be the real published value; do not guess or omit it.
    technical_analysis: Optional deeper mechanism/root-cause detail.
    fix_effort: One of ``trivial`` / ``low`` / ``medium`` / ``high``
        (dependency upgrades are usually ``trivial``/``low``).
    introduced_by: For a **transitive** dependency, the direct
        dependency (from the project's own manifest) that pulls the
        vulnerable package in, as ``name@version`` (e.g.
        ``express@4.18.1``). Omit when the vulnerable package is
        itself a direct dependency.
    dependency_path: The resolution chain from the direct dependency
        to the vulnerable package, joined with `` > `` (e.g.
        ``express@4.18.1 > body-parser@1.20.0 > qs@6.10.2``). Omit
        for direct dependencies.
    manifest_path: **Required.** The repo-relative path of the
        lockfile/manifest where the vulnerable version was observed —
        trivy's ``Target`` (e.g. ``package-lock.json``,
        ``services/api/pom.xml``). Strip any scan-workspace or repo
        checkout directory prefix so the path is relative to the
        repository root. This binds the finding to its exact file so
        remediation can target the right repository.
    reachability: **Required.** The verdict of the usage analysis for
        this CVE — ``reachable`` / ``not_reachable`` / ``not_applicable``.
        Claim only what the evidence proves; there is no ``unknown``,
        finish the analysis before filing.
    reachability_evidence: **Required.** The concrete proof for the
        verdict: repo-relative ``file:line`` of the import and of the
        call that reaches the affected symbol, the search scope and
        negative result behind ``not_applicable``, or the condition that
        keeps the vulnerable path from running behind ``not_reachable``.
        Whenever the affected symbol is called, also give the
        **source-to-sink trace** here: start at the vulnerable package
        call site and walk backwards hop by hop to the entry point
        that carries the input (HTTP route, CLI argument, queue
        message, webhook, config file), going one step deeper whenever
        a hop is a wrapper. Write it as ``entry point -> intermediate
        call -> package call`` with a ``file:line`` per hop, name what
        each hop enforces (auth, role check, validation, a flag that
        is off in production), and say who controls the input.
    code_locations: Where application code imports or calls the package —
        the evidence behind your ``reachability`` claim. List of dicts,
        same shape as ``create_vulnerability_report``::

            {"file": "src/api/client.ts", "start_line": 14, "end_line": 14,
             "snippet": "const x = require('pkg')", "label": "imports it"}

        Cite the repo-relative ``file`` and the exact 1-based
        ``start_line`` where ``snippet`` actually sits — verify against
        the real file, never guess. A location may also propose
        the fix itself: ``fix_before`` (verbatim current code, e.g. the
        manifest pin line) + ``fix_after`` (same lines with the fixed
        version) — that combination requires ``fix_verification``.
    fix_verification: Required whenever any ``code_locations`` entry
        carries ``fix_after``. Same bar as a normal finding: security
        closure, bypass review, preserved behavior, and how each was
        checked.
    contextual_cvss_breakdown: **Required.** Full CVSS v3.1 rating of this
        CVE **in this codebase** — the same 8-metric object as
        ``create_vulnerability_report``'s ``cvss_breakdown``:
        ``attack_vector`` (N/A/L/P), ``attack_complexity`` (L/H),
        ``privileges_required`` (N/L/H), ``user_interaction`` (N/R),
        ``scope`` (U/C), ``confidentiality`` / ``integrity`` /
        ``availability`` (N/L/H). All 8 metrics are required when the
        field is set, and the contextual score/vector are computed
        from them — you never supply a score. Start from the
        advisory's published metrics and change only what the
        **source-to-sink trace** you recorded in
        ``reachability_evidence`` proves is different here: derive
        ``attack_vector`` / ``privileges_required`` /
        ``user_interaction`` from what the entry point actually
        requires, ``attack_complexity`` from the preconditions the
        hops enforce, and the impact metrics from the data and
        privileges reachable at the sink. When provided, this rating
        determines the finding's severity; ``advisory_cvss`` stays as
        the published reference. Send it on every report: when the
        trace does not change the published rating, or when you could
        not complete the trace, repeat the advisory's own metrics and
        adjust only what the usage level itself proves (a package the
        code never imports is normally ``N`` on all three impact
        metrics), then say so in the reasoning.
    contextual_cvss_reasoning: **Required.** Two to four detailed
        sentences that a reviewer can verify without opening the repo:
        how the application uses the package, which call sites or
        configuration you inspected (repo-relative ``file:line``),
        which input reaches the vulnerable code and whether an
        attacker controls it, and what the adjustment therefore
        changes. State the source-to-sink chain explicitly, hop by
        hop, as ``entry point -> intermediate call -> package call``
        with a ``file:line`` for each hop. Cite concrete evidence,
        never a generic statement such as "low risk". The user reads
        this text next to the adjusted score, so an adjustment
        without it is discarded.
