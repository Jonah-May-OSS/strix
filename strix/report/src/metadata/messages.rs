//! Stable validation messages returned by the report API.
pub(super) const MISSING_MANIFEST: &str = concat!(
    "manifest_path is required: pass the repo-relative path of the lockfile/manifest where ",
    "the vulnerable version was observed (trivy's Target, e.g. 'package-lock.json' or ",
    "'services/api/pom.xml'). It binds the finding to its exact file so remediation can ",
    "target the right repository.",
);
pub(super) const FIX_VERIFICATION: &str = concat!(
    "fix_verification is REQUIRED when any code_location carries a 'fix_after' - a ",
    "suggestion a reviewer can click to apply must be verified first. State, in order: (1) ",
    "security closure - re-trace the source->sink path through the PATCHED code and say ",
    "why it is now blocked; (2) bypass review - re-read the diff without your original ",
    "rationale and name the equivalent sinks, sibling call sites, and alternate malicious ",
    "input classes you checked; (3) preserved behavior - the legitimate inputs, APIs, and ",
    "error semantics that still work; (4) how each was checked (executed vs. reasoned), ",
    "naming any unrun check as an explicit gap. If you cannot make these statements, drop ",
    "'fix_after' and leave the location informational.",
);
pub(super) const MISSING_BREAKDOWN: &str = concat!(
    "contextual_cvss_breakdown is required: rate the CVE in this codebase with all 8 CVSS ",
    "v3.1 metrics (attack_vector, attack_complexity, privileges_required, ",
    "user_interaction, scope, confidentiality, integrity, availability). When your trace ",
    "does not change the published rating, repeat the advisory's own metrics and adjust ",
    "only what the usage level proves - a package the code never imports is normally N on ",
    "all three impact metrics.",
);
pub(super) const MISSING_REASONING: &str = concat!(
    "contextual_cvss_reasoning is required: state what you observed in this codebase that ",
    "justifies the contextual rating. A contextual score with no reasoning is not shown.",
);
pub(super) const MISSING_SCORE: &str = concat!(
    "advisory_cvss is required: read the published advisory base score (0.0-10.0) off the ",
    "advisory (trivy CVSS / NVD / GHSA). It is the published reference the finding is ",
    "rated against — do not omit it or the finding cannot be rated.",
);
pub(super) const MISSING_COUNTEREVIDENCE: &str = concat!(
    "Counterevidence cannot be empty - state the strongest evidence against this finding, ",
    "or what you checked and found none (e.g. 'no input validation, WAF, or authorization ",
    "check found on this path')",
);
pub(super) const MISSING_CONDITIONS: &str = concat!(
    "severity_change_conditions cannot be empty - state the one concrete piece of evidence ",
    "that would raise or lower the severity",
);
pub(super) const MISSING_RATIONALE: &str = concat!(
    "confidence_rationale is required when confidence is not 'high' - name the gap (e.g. ",
    "static-only trace, unconfirmed reachability, no runtime access)",
);
pub(super) const UNUSABLE_LOCATIONS: &str = concat!(
    "code_locations were dropped as unusable - every location needs a relative 'file' and ",
    "an integer 'start_line'",
);
pub(super) const REVISION_NO_RATING: &str = concat!(
    "cvss_breakdown is required: this dependency finding carries no contextual rating yet, ",
    "so contextual_cvss_reasoning has nothing to explain",
);
pub(super) const REVISION_NO_REASON: &str = concat!(
    "contextual_cvss_reasoning is required: a dependency finding is re-rated with the ",
    "cvss_breakdown observed in this codebase together with the reasoning a reader can ",
    "check",
);
pub(super) const UPDATE_FIELDS: &[&str] = &[
    "title",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "remediation_steps",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence_rationale",
    "severity_change_conditions",
    "endpoint",
    "method",
    "fix_verification",
    "fix_pr_body",
    "contextual_cvss_reasoning",
];
