//! Administrative command definitions. Keep these as typed data so the
//! shared parser and offline help read exactly the same parameter records.
use super::api::*;
use pyo3::types::PyTuple;

type Text = &'static str;

struct Param {
    name: Text,
    kind: Text,
    help: Text,
    required: bool,
    flag: Option<Text>,
}

const fn param(name: Text, kind: Text, help: Text) -> Param {
    Param {
        name,
        kind,
        help,
        required: false,
        flag: None,
    }
}

impl Param {
    const fn required(mut self) -> Self {
        self.required = true;
        self
    }
    const fn flag(mut self, flag: Text) -> Self {
        self.flag = Some(flag);
        self
    }
}

struct Command {
    verb: Text,
    method: Text,
    path: Text,
    help: Text,
    query: &'static [Param],
    body: &'static [Param],
    link: Option<Text>,
    binary: bool,
}

const fn command(verb: Text, method: Text, path: Text, help: Text) -> Command {
    Command {
        verb,
        method,
        path,
        help,
        query: &[],
        body: &[],
        link: None,
        binary: false,
    }
}

impl Command {
    const fn binary(mut self) -> Self {
        self.binary = true;
        self
    }
    const fn query(mut self, params: &'static [Param]) -> Self {
        self.query = params;
        self
    }
    const fn body(mut self, params: &'static [Param]) -> Self {
        self.body = params;
        self
    }
    const fn link(mut self, name: Text) -> Self {
        self.link = Some(name);
        self
    }
}

fn parameters<'p>(class: &Obj<'p>, params: &[Param]) -> PyResult<Bound<'p, PyTuple>> {
    let values = params
        .iter()
        .map(|p| class.call1((p.name, p.kind, p.required, p.help, p.flag)))
        .collect::<PyResult<Vec<_>>>()?;
    PyTuple::new(class.py(), values)
}

#[pyfunction]
pub(super) fn administrative_commands<'p>(
    cmd: &Obj<'p>,
    param_type: &Obj<'p>,
) -> PyResult<Map<'p>> {
    let py = cmd.py();
    let groups = PyDict::new(py);
    for &(name, commands) in ADMIN {
        let verbs = PyDict::new(py);
        for entry in commands {
            let options = PyDict::new(py);
            options.set_item("query", parameters(param_type, entry.query)?)?;
            options.set_item("body", parameters(param_type, entry.body)?)?;
            options.set_item("link", entry.link)?;
            if entry.binary {
                options.set_item("binary", true)?;
            }
            let value = cmd.call((entry.method, entry.path, entry.help), Some(&options))?;
            verbs.set_item(entry.verb, value)?;
        }
        groups.set_item(name, verbs)?;
    }
    Ok(groups)
}

// Preserve the historic help and shell-completion order. Most groups are
// wholly administrative. In mixed groups, insert the following block of
// additional verbs immediately after its administrative anchor.
fn following(group: &str, anchor: &str) -> &'static [Text] {
    match (group, anchor) {
        ("scans" | "chat", "list") => &["start"],
        ("schedules" | "connectors", "list") => &["create"],
        ("scans", "cancel") => &["message"],
        ("scans", "report") => &["rerun", "retest-all"],
        ("vulns", "update") => &["retest", "retest-bulk"],
        ("repos", "remove") => &["supply-chain scan"],
        ("schedules", "get") => &["update"],
        ("chat", "get") => &["send"],
        ("chat", "files archive") => &[
            "credentials",
            "credentials set",
            "credentials clear",
            "domains set",
            "terminal",
        ],
        _ => &[],
    }
}

#[pyfunction]
fn command_catalog<'p>(cmd: &Obj<'p>, param_type: &Obj<'p>, extra: &Map<'p>) -> PyResult<Map<'p>> {
    let groups = administrative_commands(cmd, param_type)?;
    for (key, additions) in extra.iter() {
        let group = key.extract::<String>()?;
        let admin = groups
            .get_item(&key)?
            .ok_or_else(|| PyValueError::new_err(format!("Unknown group {group}")))?;
        let remaining = additions.cast::<PyDict>()?.copy()?;
        let ordered = PyDict::new(cmd.py());
        for (verb, item) in admin.cast::<PyDict>()?.iter() {
            if remaining.contains(&verb)? {
                return Err(PyValueError::new_err(format!(
                    "Duplicate command in {group}: {verb}"
                )));
            }
            ordered.set_item(&verb, item)?;
            for name in following(&group, &verb.extract::<String>()?) {
                if let Some(entry) = remaining.get_item(*name)? {
                    ordered.set_item(*name, entry)?;
                    remaining.del_item(*name)?;
                }
            }
        }
        ordered.call_method1("update", (remaining,))?;
        groups.set_item(key, ordered)?;
    }
    Ok(groups)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    for (key, items) in [("DEFAULT_VERBS", DEFAULT_VERBS), ("GROUP_HELP", GROUP_HELP)] {
        let table = PyDict::new(m.py());
        for &(group, value) in items {
            table.set_item(group, value)?;
        }
        m.add(key, table)?;
    }
    m.add_function(wrap_pyfunction!(command_catalog, m)?)?;
    m.add_function(wrap_pyfunction!(administrative_commands, m)?)
}

#[test]
fn each_default_names_a_unique_read_command() {
    use std::collections::HashSet;
    let defaults: std::collections::HashMap<_, _> = DEFAULT_VERBS.iter().copied().collect();
    for &(name, commands) in ADMIN {
        let mut verbs = HashSet::new();
        for entry in commands {
            assert!(verbs.insert(entry.verb), "{name} {}", entry.verb);
        }
        if let Some(&verb) = defaults.get(name) {
            assert!(
                commands
                    .iter()
                    .any(|entry| entry.verb == verb && entry.method == "GET"),
                "{name}"
            );
        } else {
            assert_eq!(name, "uploads");
        }
        assert!(GROUP_HELP.iter().any(|&(group, _)| group == name));
    }
}

const ADMIN: &[(Text, &[Command])] = &[
    ("scans", SCANS),
    ("vulns", VULNS),
    ("domains", DOMAINS),
    ("repos", REPOS),
    ("supply-chain", SUPPLY_CHAIN),
    ("schedules", SCHEDULES),
    ("pr-reviews", PR_REVIEWS),
    ("billing", BILLING),
    ("chat", CHAT),
    ("knowledge", KNOWLEDGE),
    ("org", ORG),
    ("integrations", INTEGRATIONS),
    ("connectors", CONNECTORS),
    ("webhooks", WEBHOOKS),
    ("analytics", ANALYTICS),
    ("audit", AUDIT),
    ("costs", COSTS),
    ("llm-settings", LLM_SETTINGS),
    ("settings", SETTINGS),
    ("license", LICENSE),
    ("tokens", TOKENS),
    ("uploads", UPLOADS),
    ("workspaces", WORKSPACES),
];

const BILLING: &[Command] = &[
    command(
        "credits",
        "GET",
        "/billing/credits",
        "Get the credit balance of the workspace.",
    ),
    command(
        "topup",
        "POST",
        "/billing/topup",
        "Buy credits with an agent payment (HTTP 402 flow).",
    )
    .body(&[param("credits", "int", "Number of credits to buy.").required()]),
    command(
        "subscribe",
        "POST",
        "/billing/checkout",
        "Create a checkout link for a plan or a credit pack. A person completes the payment.",
    )
    .body(&[
        param(
            "product",
            "str",
            "Product to buy: strix_cloud, strix_startup, or strix_top_up.",
        )
        .required()
        .flag("plan"),
        param("success_url", "str", "Page to open after the payment."),
    ])
    .link("checkout_url"),
    command(
        "portal",
        "POST",
        "/billing/portal",
        "Create a billing portal link. A person manages the card and the plan there.",
    )
    .link("portal_url"),
    command(
        "auto-topup",
        "GET",
        "/billing/auto-topup",
        "Get the automatic top-up settings.",
    ),
    command(
        "auto-topup update",
        "PUT",
        "/billing/auto-topup",
        "Update the automatic top-up settings.",
    )
    .body(&[
        param("enabled", "bool", "Turn automatic top-up on or off.").required(),
        param("topup_credits", "int", "Credits to buy on each top-up.").required(),
        param(
            "monthly_cap_credits",
            "int",
            "Monthly credit cap for automatic top-ups.",
        ),
    ]),
];

const KNOWLEDGE: &[Command] = &[
    command("list", "GET", "/knowledge", "List knowledge documents.").query(&[
        param("source_type", "str", ""),
        param("search", "str", ""),
        param("limit", "int", "Maximum documents to return."),
    ]),
    command("add", "POST", "/knowledge", "Add a knowledge document.").body(&[
        param("title", "str", "Document title.").required(),
        param("content", "str", "Document content.").required(),
        param("tags", "list", "Tags for the document."),
        param("metadata", "json", "JSON metadata for the document."),
    ]),
    command(
        "update",
        "PATCH",
        "/knowledge/{documentId}",
        "Update a knowledge document.",
    )
    .body(&[
        param("title", "str", "Document title."),
        param("content", "str", "Document content."),
        param("tags", "list", "Tags for the document."),
        param("metadata", "json", "JSON metadata for the document."),
    ]),
    command(
        "delete",
        "DELETE",
        "/knowledge/{documentId}",
        "Delete a knowledge document.",
    ),
    command(
        "policies",
        "GET",
        "/knowledge/policies",
        "List knowledge policies.",
    ),
    command(
        "policies add",
        "POST",
        "/knowledge/policies",
        "Add a knowledge policy.",
    )
    .body(&[
        param("policy_key", "str", "Policy key.")
            .required()
            .flag("key"),
        param("policy_value", "str", "Policy content.")
            .required()
            .flag("content"),
        param("policy_type", "str", "Policy type. Defaults to constraint."),
        param("is_active", "bool", "Turn the policy on or off.").flag("enabled"),
        param("metadata", "json", "JSON metadata for the policy."),
    ]),
    command(
        "policies delete",
        "DELETE",
        "/knowledge/policies/{policyKey}",
        "Delete a knowledge policy.",
    ),
    command(
        "repos",
        "GET",
        "/knowledge/repos",
        "List repositories with knowledge entries.",
    ),
    command(
        "repos entries",
        "GET",
        "/knowledge/repos/{repo}/entries",
        "List the knowledge entries of a repository.",
    ),
    command(
        "repos profile",
        "PATCH",
        "/knowledge/repos/{repo}/profile",
        "Update the knowledge profile of a repository. Use --data for the fields.",
    ),
];

const ORG: &[Command] = &[
    command("get", "GET", "/organization", "Get the organization."),
    command(
        "update",
        "PATCH",
        "/organization",
        "Update the organization.",
    )
    .body(&[param("name", "str", "Organization name.").required()]),
    command(
        "members",
        "GET",
        "/organization/members",
        "List the organization members.",
    ),
    command(
        "members invite",
        "POST",
        "/organization/members",
        "Invite a member to the organization.",
    )
    .body(&[
        param("email", "str", "Email address of the new member.").required(),
        param(
            "role",
            "str",
            "Member role, for example admin, analyst, or viewer.",
        ),
        param("scopes", "list", "RBAC scopes for the member."),
    ]),
    command(
        "members update",
        "PATCH",
        "/organization/members/{membershipId}",
        "Update a member of the organization.",
    )
    .body(&[
        param("role", "str", "Member role.").required(),
        param("scopes", "list", "RBAC scopes for the member."),
    ]),
    command(
        "members remove",
        "DELETE",
        "/organization/members/{membershipId}",
        "Remove a member.",
    ),
    command(
        "invitations",
        "GET",
        "/organization/invitations",
        "List open invitations.",
    ),
    command(
        "invitations revoke",
        "DELETE",
        "/organization/invitations/{invitationId}",
        "Revoke an invitation.",
    ),
];

const WEBHOOKS: &[Command] = &[
    command("list", "GET", "/webhooks", "List webhooks."),
    command("create", "POST", "/webhooks", "Create a webhook.").body(&[
        param("url", "str", "Delivery URL.").required(),
        param("events", "list", "Event names to deliver.").required(),
        param("business_unit", "str", "Business unit filter."),
        param("is_active", "bool", "Turn the webhook on or off."),
    ]),
    command("get", "GET", "/webhooks/{webhookId}", "Get one webhook."),
    command(
        "update",
        "PATCH",
        "/webhooks/{webhookId}",
        "Update a webhook.",
    )
    .body(&[
        param("url", "str", "Delivery URL."),
        param("events", "list", "Event names to deliver."),
        param("business_unit", "str", "Business unit filter."),
        param("is_active", "bool", "Turn the webhook on or off."),
        param("rotate_secret", "bool", "Create a new signing secret."),
    ]),
    command(
        "delete",
        "DELETE",
        "/webhooks/{webhookId}",
        "Delete a webhook.",
    ),
    command(
        "deliveries",
        "GET",
        "/webhooks/{webhookId}/deliveries",
        "List the deliveries of a webhook.",
    )
    .query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
    ]),
];

const ANALYTICS: &[Command] = &[
    command(
        "overview",
        "GET",
        "/analytics/overview",
        "Get the analytics overview.",
    )
    .query(&[
        param("range", "str", ""),
        param("from", "str", ""),
        param("to", "str", ""),
    ]),
    command(
        "stats",
        "GET",
        "/analytics/stats",
        "Get the analytics statistics.",
    ),
    command(
        "scan-frequency",
        "GET",
        "/analytics/scan-frequency",
        "Get the scan frequency data.",
    )
    .query(&[param("tz", "str", "")]),
];

const AUDIT: &[Command] = &[
    command("list", "GET", "/audit", "List audit log entries.").query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-1000)."),
        param("action", "str", ""),
        param("resource_type", "str", ""),
        param("actor_id", "str", ""),
        param("date_from", "str", ""),
        param("date_to", "str", ""),
        param(
            "format",
            "str",
            "Output format: json, csv, ndjson, jsonl, snowflake, or splunk.",
        ),
        param(
            "all",
            "bool",
            "Stream all matches when exporting instead of one page.",
        ),
    ]),
];

const COSTS: &[Command] = &[
    command(
        "overview",
        "GET",
        "/llm-costs",
        "Self-hosted only: show the LLM cost overview.",
    )
    .query(&[
        param("range", "str", ""),
        param("from", "str", ""),
        param("to", "str", ""),
    ]),
    command(
        "run",
        "GET",
        "/llm-costs/runs/{runType}/{runId}",
        "Self-hosted only: get the LLM costs of one run.",
    ),
];

const LLM_SETTINGS: &[Command] = &[
    command(
        "get",
        "GET",
        "/llm-settings",
        "Self-hosted only: get the LLM settings.",
    ),
    command(
        "update",
        "PUT",
        "/llm-settings",
        "Self-hosted only: update the LLM settings.",
    )
    .body(&[
        param("modelConfigs", "json", "JSON list of model configurations.")
            .required()
            .flag("model-configs"),
        param("assignments", "json", "JSON map of model assignments.").required(),
    ]),
];

const SETTINGS: &[Command] = &[
    command(
        "notifications",
        "GET",
        "/settings/notifications",
        "Get the notification settings.",
    ),
    command(
        "notifications update",
        "PATCH",
        "/settings/notifications",
        "Update the notification settings.",
    )
    .body(&[
        param(
            "sla_reminders_enabled",
            "bool",
            "Turn SLA reminders on or off.",
        ),
        param("sla_reminder_email", "bool", "Send SLA reminders by email."),
        param("sla_reminder_slack", "bool", "Send SLA reminders to Slack."),
        param("sla_warning_days", "int", "Days before an SLA warning."),
    ]),
];

const LICENSE: &[Command] = &[command(
    "show",
    "GET",
    "/license",
    "Get the license information.",
)];

const WORKSPACES: &[Command] = &[
    command(
        "list",
        "GET",
        "/workspaces",
        "List the workspaces of your account.",
    ),
    command(
        "create",
        "POST",
        "/workspaces",
        "Create a workspace and become its admin.",
    )
    .body(&[param("name", "str", "Workspace name.").required()]),
];

const GIT_TOKEN_BODY: &[Param] = &[
    param("access_token", "str", "Provider access token.")
        .required()
        .flag("provider-token"),
    param(
        "instance_url",
        "str",
        "GitLab base URL, for example https://gitlab.com.",
    ),
    param("account_email", "str", "Bitbucket account email address."),
    param(
        "installation_id",
        "int",
        "Existing installation ID to update.",
    ),
];

const SCANS: &[Command] = &[
    command("list","GET","/scans","List scans.").query(&[param("page", "int", "Results page (starts at 1)."),param("limit", "int", "Results per page (1-100)."),param("status", "str", ""),param("scan_type", "str", ""),param("date_from", "str", ""),param("date_to", "str", ""),param("domain_id", "str", ""),param("repository_id", "str", ""),param("search", "str", ""),param("include_retests", "bool", "Include per-finding retest scans."),param("sort_by", "str", "Sort key; currently created_at."),param("sort_order", "str", "Sort order: asc or desc.")]),
    command("get","GET","/scans/{scanId}","Get one scan."),
    command("delete","DELETE","/scans/{scanId}","Delete a scan."),
command("agents","GET","/scans/{scanId}/agents","List the agents of a scan."),
    command("cancel","POST","/scans/{scanId}/cancel","Cancel a running scan."),
command("report","GET","/scans/{scanId}/report","Download the scan report.").query(&[param("format", "str", "Report content: technical (default), retest, attestation, or executive_summary. Advanced formats require Enterprise."),param("type", "str", "Rendered file type: pdf (default) or docx. DOCX requires Enterprise."),param("providerName", "str", "Enterprise report-cover provider name (up to 80 characters).").flag("provider-name"),param("memberName0", "str", "First Enterprise report preparer's name (up to 120 characters).").flag("member-name-0"),param("memberEmail0", "str", "First Enterprise report preparer's email address.").flag("member-email-0"),param("memberName1", "str", "Second Enterprise report preparer's name (up to 120 characters).").flag("member-name-1"),param("memberEmail1", "str", "Second Enterprise report preparer's email address.").flag("member-email-1")]).binary(),
    command("retests","GET","/scans/{scanId}/retests","List the retests of a scan."),
    command("sarif","GET","/scans/{scanId}/sarif","Download the scan findings as SARIF.").query(&[param("repository", "str", "")]).binary(),
    command("sarif-upload","POST","/scans/{scanId}/sarif","Upload the scan findings to GitHub code scanning.").body(&[param("repository", "str", "Repository full name."),param("ref", "str", "Git ref for the upload."),param("commit_sha", "str", "Commit SHA for the upload."),param("checkout_uri", "str", "Checkout URI for the upload."),param("github_api_base_url", "str", "GitHub API base URL.")]),
    command("template","GET","/scans/{scanId}/template","Get the scan configuration template."),
    command("trace","GET","/scans/{scanId}/trace","List trace events for one agent of a scan.").query(&[param("agent_id", "str", "Agent ID to read the trace for.").required(),param("cursor", "str", ""),param("limit", "int", ""),param("tool_name", "str", "")]),
    command("trace-event","GET","/scans/{scanId}/trace/{eventId}","Get one trace event of a scan."),
];

const VULNS: &[Command] = &[
    command("list", "GET", "/vulnerabilities", "List vulnerabilities.").query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
        param("scan_id", "str", ""),
        param("severity", "str", ""),
        param("status", "str", ""),
        param("search", "str", ""),
        param("from", "str", ""),
        param("to", "str", ""),
        param("domain_id", "str", ""),
        param("repository_id", "str", ""),
        param("finding_type", "str", ""),
        param("dependency_relation", "str", ""),
        param("reachability", "str", ""),
        param("sort_by", "str", ""),
        param("sort_order", "str", "Sort order: asc or desc."),
    ]),
    command(
        "get",
        "GET",
        "/vulnerabilities/{vulnerabilityId}",
        "Get one vulnerability.",
    ),
    command(
        "history",
        "GET",
        "/vulnerabilities/{vulnerabilityId}/history",
        "Get the change history of a vulnerability.",
    ),
    command(
        "update",
        "PATCH",
        "/vulnerabilities/{vulnerabilityId}",
        "Update the status or severity of a vulnerability.",
    )
    .body(&[
        param(
            "status",
            "str",
            "New status: open, in_progress, snoozed, fixed, ignored, or not_affected.",
        ),
        param("note", "str", "Note that explains the change."),
        param("severity", "str", "New severity."),
        param("severity_reason", "str", "Reason for the severity change."),
    ]),
    command(
        "fix-pr",
        "POST",
        "/vulnerabilities/{vulnerabilityId}/create-fix-pr",
        "Create a fix pull request for a vulnerability.",
    ),
    command(
        "push",
        "POST",
        "/vulnerabilities/{vulnerabilityId}/push",
        "Push one vulnerability to an issue tracker.",
    )
    .body(&[
        param(
            "provider",
            "str",
            "Tracker provider, for example jira or linear.",
        )
        .required(),
        param("collection_id", "str", "Tracker project or collection ID."),
    ]),
    command(
        "push-bulk",
        "POST",
        "/vulnerabilities/bulk-push",
        "Push many vulnerabilities to an issue tracker.",
    )
    .body(&[
        param(
            "provider",
            "str",
            "Tracker provider, for example jira or linear.",
        )
        .required(),
        param("vulnerability_ids", "list", "Vulnerability IDs to push.").required(),
        param("collection_id", "str", "Tracker project or collection ID."),
    ]),
];

const DOMAINS: &[Command] = &[
    command("list", "GET", "/domains", "List domain assets.").query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
        param("search", "str", ""),
        param("verified", "str", ""),
        param("business_unit", "str", ""),
        param("tags", "str", ""),
        param("sort_by", "str", ""),
        param("sort_order", "str", "Sort order: asc or desc."),
    ]),
    command("add", "POST", "/domains", "Add a domain asset.").body(&[
        param("domain", "str", "Domain name or URL.").required(),
        param(
            "asset_type",
            "str",
            "Asset type, for example web_app or api.",
        )
        .required(),
        param("context", "str", "Extra context about the asset."),
        param("tags", "list", "Tags for the asset."),
        param("business_unit", "str", "Business unit for the asset."),
    ]),
    command(
        "update",
        "PATCH",
        "/domains/{domainId}",
        "Update a domain asset.",
    )
    .body(&[
        param("context", "str", "Extra context about the asset."),
        param("tags", "list", "Tags for the asset."),
        param("business_unit", "str", "Business unit for the asset."),
    ]),
    command(
        "remove",
        "DELETE",
        "/domains/{domainId}",
        "Remove a domain asset.",
    ),
    command(
        "verify",
        "POST",
        "/domains/{domainId}/verify",
        "Verify domain ownership.",
    ),
    command(
        "auto-verify",
        "POST",
        "/domains/{domainId}/auto-verify",
        "Verify domain ownership through a DNS provider.",
    )
    .body(&[param("provider", "str", "DNS provider name.").required()]),
];

const REPOS: &[Command] = &[
    command("list", "GET", "/repositories", "List repository assets.").query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
        param("search", "str", ""),
        param("business_unit", "str", ""),
        param("tags", "str", ""),
        param("sort_by", "str", ""),
        param("sort_order", "str", "Sort order: asc or desc."),
    ]),
    command(
        "add",
        "POST",
        "/repositories",
        "Add a repository asset. Use --data for the fields.",
    ),
    command(
        "update",
        "PATCH",
        "/repositories/{repositoryId}",
        "Update a repository asset.",
    )
    .body(&[
        param("pr_review_enabled", "bool", "Turn PR reviews on or off."),
        param(
            "pr_review_approvals_enabled",
            "bool",
            "Let reviews approve clean PRs.",
        ),
        param(
            "pr_review_non_blocking",
            "bool",
            "Make review verdicts non-blocking.",
        ),
        param(
            "pr_review_on_push",
            "bool",
            "Review new pushes to open PRs.",
        ),
        param("tags", "list", "Tags for the asset."),
        param("business_unit", "str", "Business unit for the asset."),
    ]),
    command(
        "remove",
        "DELETE",
        "/repositories/{repositoryId}",
        "Remove a repository asset.",
    ),
    command(
        "supply-chain summary",
        "GET",
        "/repositories/{repositoryId}/supply-chain/summary",
        "Get the supply-chain summary of a repository.",
    )
    .query(&[param("job_id", "str", ""), param("snapshot_id", "str", "")]),
    command(
        "supply-chain findings",
        "GET",
        "/repositories/{repositoryId}/supply-chain/findings",
        "List the supply-chain findings of a repository.",
    )
    .query(&[
        param("job_id", "str", ""),
        param("snapshot_id", "str", ""),
        param("component_id", "str", ""),
    ]),
    command(
        "supply-chain components",
        "GET",
        "/repositories/{repositoryId}/supply-chain/components",
        "List the dependency components of a repository.",
    )
    .query(&[
        param("job_id", "str", ""),
        param("snapshot_id", "str", ""),
        param("component_id", "str", ""),
        param("ecosystem", "str", ""),
        param("status", "str", ""),
        param("relationship", "str", ""),
        param("source_file", "str", ""),
        param("q", "str", ""),
        param("changed", "str", ""),
        param("limit", "int", "Maximum components to return."),
        param("offset", "int", "Number of components to skip."),
    ]),
    command(
        "supply-chain sbom",
        "GET",
        "/repositories/{repositoryId}/supply-chain/sbom",
        "Download the SBOM of a repository.",
    )
    .query(&[
        param("job_id", "str", ""),
        param("snapshot_id", "str", ""),
        param("format", "str", ""),
    ])
    .binary(),
    command(
        "supply-chain policy",
        "PATCH",
        "/repositories/{repositoryId}/supply-chain/policy",
        "Update the supply-chain policy of a repository.",
    )
    .body(&[
        param(
            "supply_chain_enabled",
            "bool",
            "Turn supply-chain scans on or off.",
        ),
        param(
            "supply_chain_pr_checks_enabled",
            "bool",
            "Run checks on pull requests.",
        ),
        param(
            "supply_chain_policy_mode",
            "str",
            "Policy mode for new findings.",
        ),
    ]),
];

const SUPPLY_CHAIN: &[Command] = &[command(
    "summary",
    "GET",
    "/supply-chain/summary",
    "Get the organization supply-chain summary.",
)];

const PR_REVIEWS: &[Command] = &[
    command("list", "GET", "/pr-reviews", "List PR reviews.").query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
        param("search", "str", ""),
        param("status", "str", ""),
        param("group", "str", ""),
        param("pr_state", "str", ""),
        param("repository_full_name", "str", ""),
        param("date_from", "str", ""),
        param("date_to", "str", ""),
        param("sort_by", "str", ""),
        param("sort_order", "str", ""),
        param(
            "include_counts",
            "bool",
            "Include exact disposition counts.",
        ),
    ]),
    command(
        "get",
        "GET",
        "/pr-reviews/{prReviewId}",
        "Get one PR review.",
    ),
    command(
        "findings",
        "GET",
        "/pr-reviews/findings",
        "List PR review findings.",
    )
    .query(&[
        param("page", "int", "Results page (starts at 1)."),
        param("limit", "int", "Results per page (1-100)."),
        param("severity", "str", ""),
        param("pr_state", "str", ""),
        param("search", "str", ""),
        param("repository_full_name", "str", ""),
        param(
            "include_stats",
            "bool",
            "Include all-time impact statistics.",
        ),
    ]),
    command("start", "POST", "/pr-reviews/start", "Start a PR review.").body(&[
        param(
            "provider",
            "str",
            "Git provider: github, gitlab, or bitbucket.",
        )
        .required(),
        param("installation_id", "int", "Provider installation ID.").required(),
        param("repository_full_name", "str", "Repository full name.").required(),
        param("pr_number", "int", "Pull request number.").required(),
    ]),
    command(
        "settings",
        "GET",
        "/pr-reviews/settings",
        "Get the PR review settings.",
    ),
    command(
        "settings update",
        "PATCH",
        "/pr-reviews/settings",
        "Update the PR review settings. Use --data for fields that have no option.",
    )
    .body(&[
        param("review_on_push", "bool", "Review new pushes to open PRs."),
        param("block_on_findings", "bool", "Block PRs that have findings."),
        param("blocking_severities", "list", "Severities that block a PR."),
        param("approve_clean_prs", "bool", "Approve PRs without findings."),
        param("target_branches", "list", "Branches that get reviews."),
    ]),
];

const CHAT: &[Command] = &[
    command("list", "GET", "/chat", "List chat sessions."),
    command("get", "GET", "/chat/{chatId}", "Get one chat session."),
    command(
        "findings",
        "GET",
        "/chat/{chatId}/findings",
        "List the findings of a chat session.",
    ),
    command(
        "finding",
        "GET",
        "/chat/{chatId}/findings/{findingId}",
        "Get one finding of a chat session.",
    ),
    command(
        "finding file",
        "POST",
        "/chat/{chatId}/findings/{findingId}/file",
        "File a chat finding into the organization issue list.",
    ),
    command(
        "files",
        "GET",
        "/chat/{chatId}/files",
        "List the files of a chat session.",
    ),
    command(
        "files download",
        "GET",
        "/chat/{chatId}/files/download",
        "Download one file of a chat session.",
    )
    .query(&[param(
        "path",
        "str",
        "Relative path in the session, or an absolute path under /workspace.",
    )
    .required()])
    .binary(),
    command(
        "files archive",
        "GET",
        "/chat/{chatId}/files/archive",
        "Download all files of a chat session as an archive.",
    )
    .binary(),
    command(
        "share",
        "POST",
        "/chat/{chatId}/share",
        "Create a share link for a chat session.",
    ),
];

const INTEGRATIONS: &[Command] = &[
    command("list","GET","/integrations","List the connected integrations."),
    command("connect","POST","/integrations/{provider}/connect","Connect a Git provider. The provider is gitlab or bitbucket.").body(GIT_TOKEN_BODY),
    command("validate","POST","/integrations/{provider}/validate","Validate a Git provider token. The provider is gitlab or bitbucket.").body(GIT_TOKEN_BODY),
    command("install","POST","/integrations/{provider}/install-url","Create an installation link. The provider is github or slack. A person approves it.").link("url"),
    command("disconnect","DELETE","/integrations/{provider}","Disconnect an integration.").query(&[param("installation_id", "int", "Installation ID. Required for github, gitlab, and bitbucket; unsupported for other providers.")]),
];

const CONNECTORS: &[Command] = &[
    command("list","GET","/connectors","List network connectors."),
    command("get","GET","/connectors/{connectorId}","Get one network connector.").query(&[param("include_command", "bool", "Include the one-time Docker enrollment command. The command contains sensitive connector credentials.")]),
    command("status","GET","/connectors/{connectorId}/status","Get the status of a network connector."),
];

const TOKENS: &[Command] = &[
    command("list","GET","/tokens","List API tokens.").query(&[param("type", "str", "")]),
    command("create","POST","/tokens","Create an API token.").body(&[param("type", "str", "Token type, personal or service.").required(),param("name", "str", "Token name.").required(),param("scopes", "list", "API scopes for the token."),param("rbac_scopes", "json-list", "JSON array of resource restrictions; each item has type target, tag, or business_unit and a value."),param("expires_at", "str", "Absolute expiration date/time (ISO 8601; mutually exclusive with --expires-in-days)."),param("expires_in_days", "int", "Days until the token expires.")]),
    command("revoke","DELETE","/tokens/{tokenId}","Revoke an API token."),
];

const DEFAULT_VERBS: &[(Text, Text)] = &[
    ("scans", "list"),
    ("vulns", "list"),
    ("domains", "list"),
    ("repos", "list"),
    ("workspaces", "list"),
    ("schedules", "list"),
    ("pr-reviews", "list"),
    ("billing", "credits"),
    ("chat", "list"),
    ("knowledge", "list"),
    ("org", "get"),
    ("integrations", "list"),
    ("connectors", "list"),
    ("webhooks", "list"),
    ("analytics", "overview"),
    ("costs", "overview"),
    ("audit", "list"),
    ("llm-settings", "get"),
    ("settings", "notifications"),
    ("license", "show"),
    ("tokens", "list"),
    ("supply-chain", "summary"),
];

const GROUP_HELP: &[(Text, Text)] = &[
    ("scans", "Start, watch, and manage scans"),
    ("vulns", "Triage and remediate vulnerabilities"),
    ("domains", "Manage domain assets and test users"),
    ("repos", "Manage repository assets and supply-chain scans"),
    ("supply-chain", "Organization supply-chain summary"),
    ("schedules", "Manage scan schedules"),
    ("pr-reviews", "Manage pull request reviews"),
    ("billing", "Credits, top-ups, and automatic top-up"),
    ("chat", "Interactive pentest chat sessions"),
    ("knowledge", "Manage the knowledge base"),
    ("org", "Manage the organization and its members"),
    (
        "integrations",
        "Connect Git providers and other integrations",
    ),
    ("workspaces", "List, create, and switch workspaces"),
    ("connectors", "Manage network connectors"),
    ("webhooks", "Manage webhooks"),
    ("analytics", "Read analytics data"),
    ("audit", "Read the audit log"),
    ("costs", "Self-hosted only: read LLM cost data"),
    (
        "llm-settings",
        "Self-hosted only: manage LLM model settings",
    ),
    ("settings", "Manage notification settings"),
    ("license", "Read license information"),
    ("tokens", "Manage API tokens"),
    ("uploads", "Upload files for scans"),
];

const SCHEDULES: &[Command] = &[
    command("list", "GET", "/schedules", "List scan schedules."),
    command("get", "GET", "/schedules/{scheduleId}", "Get one schedule."),
    command(
        "delete",
        "DELETE",
        "/schedules/{scheduleId}",
        "Delete a schedule.",
    ),
    command(
        "template",
        "GET",
        "/schedules/{scheduleId}/template",
        "Get the schedule configuration template.",
    ),
];

const UPLOADS: &[Command] = &[
    command(
        "request",
        "POST",
        "/uploads/request",
        concat!(
            "Request an upload URL. To scan local source, prefer ",
            "`strix cloud scans start --source DIR`, which packs, uploads, ",
            "and starts the scan in one step.",
        ),
    )
    .body(&[
        param("file_name", "str", "File name.").required(),
        param("file_size", "int", "File size in bytes.").required(),
        param("category", "str", "Upload category."),
    ]),
    command(
        "complete",
        "POST",
        "/uploads/complete",
        "Mark an upload as complete.",
    )
    .body(&[param("upload_id", "str", "Upload ID.").required()]),
    command(
        "delete",
        "DELETE",
        "/uploads/{uploadId}",
        "Delete an upload.",
    ),
];

#[test]
fn mixed_command_help_preserves_order_and_rejects_collisions() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "arguments")?;
        super::schema::register(&m)?;
        let cmd = m.getattr("Cmd")?;
        let param = m.getattr("P")?;
        let extra = PyDict::new(py);
        let items = PyDict::new(py);
        items.set_item("create", 1)?;
        items.set_item("custom", 2)?;
        extra.set_item("connectors", &items)?;
        let groups = command_catalog(&cmd, &param, &extra)?;
        let reviews = groups.get_item("pr-reviews")?.unwrap();
        let names = reviews.cast::<PyDict>()?.keys().extract::<Vec<String>>()?;
        assert!(names
            .windows(3)
            .any(|w| w == ["findings", "start", "settings"]));
        let start = reviews.get_item("start")?;
        assert!(start.getattr("method")?.eq("POST")?);
        assert!(start.getattr("path")?.eq("/pr-reviews/start")?);
        let body = start.getattr("body")?;
        let expected = [
            ("provider", "str"),
            ("installation_id", "int"),
            ("repository_full_name", "str"),
            ("pr_number", "int"),
        ];
        assert_eq!(body.len()?, expected.len());
        for (index, (name, kind)) in expected.into_iter().enumerate() {
            let field = body.get_item(index)?;
            assert!(field.getattr("name")?.eq(name)?);
            assert!(field.getattr("kind")?.eq(kind)?);
            assert!(field.getattr("required")?.is_truthy()?);
        }
        let verbs = groups.get_item("connectors")?.unwrap();
        assert_eq!(
            verbs.cast::<PyDict>()?.keys().extract::<Vec<String>>()?,
            ["list", "create", "get", "status", "custom"]
        );
        assert_eq!(items.len(), 2);
        items.set_item("status", 3)?;
        assert!(command_catalog(&cmd, &param, &extra)
            .unwrap_err()
            .is_instance_of::<PyValueError>(py));
        Ok(())
    })
}
