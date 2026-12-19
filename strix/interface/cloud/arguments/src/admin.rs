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
    }
}

impl Command {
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
            let value = cmd.call((entry.method, entry.path, entry.help), Some(&options))?;
            verbs.set_item(entry.verb, value)?;
        }
        groups.set_item(name, verbs)?;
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
        assert!(
            commands
                .iter()
                .any(|entry| entry.verb == defaults[name] && entry.method == "GET"),
            "{name}"
        );
        assert!(GROUP_HELP.iter().any(|&(group, _)| group == name));
    }
}

const ADMIN: &[(Text, &[Command])] = &[
    ("billing", BILLING),
    ("knowledge", KNOWLEDGE),
    ("org", ORG),
    ("webhooks", WEBHOOKS),
    ("analytics", ANALYTICS),
    ("audit", AUDIT),
    ("costs", COSTS),
    ("llm-settings", LLM_SETTINGS),
    ("settings", SETTINGS),
    ("license", LICENSE),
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
