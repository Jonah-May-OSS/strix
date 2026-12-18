//! Human table layout. The host supplies names, types and lengths, never cell contents.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;

const COPYABLE_SELECTOR_COLUMNS: &[&str] = &[
    "event_id",
    "id",
    "installation_id",
    "parent_id",
    "path",
    "policy_key",
    "repo_key",
    "retest_scan_id",
    "scan_id",
    "test_user_id",
    "vulnerability_id",
];
const INTERNAL_COLUMNS: &[&str] = &[
    "added_by",
    "avatarUrl",
    "connected_by",
    "created_by",
    "installation_id",
    "invited_by",
    "organization_id",
    "uploaded_by",
    "userId",
    "user_id",
];
const LOSSLESS_DETAIL_KEYS: &[&str] = &[
    "api_token",
    "command",
    "docker_command",
    "enrollment_command",
    "secret",
    "signing_secret",
    "token",
    "webhook_secret",
];
const PREFERRED_KEYS: &[&str] = &[
    "name",
    "title",
    "repository_full_name",
    "pr_number",
    "pr_title",
    "head_branch",
    "base_branch",
    "verdict",
    "domain",
    "target",
    "default_branch",
    "branch",
    "display_number",
    "status",
    "state",
    "workspace_state",
    "severity",
    "cve",
    "cvss",
    "finding_type",
    "findings_count",
    "open_findings_count",
    "role",
    "email",
    "firstName",
    "lastName",
    "url",
    "provider",
    "secret_prefix",
    "events",
    "action",
    "resource_type",
    "response_status",
    "attempts",
    "scan_type",
    "engagement_type",
    "estimated_credits",
    "cron_expression",
    "timezone",
    "next_run_at",
    "is_active",
    "created_at",
    "updated_at",
    "expires_at",
    "last_used_at",
    "id",
];
const DETAIL_PRIORITY_KEYS: &[&str] = &[
    "id",
    "display_number",
    "title",
    "name",
    "status",
    "state",
    "severity",
    "finding_type",
    "cve",
    "cwe",
    "cvss",
    "filed_at",
    "target",
    "location_meta",
    "urls",
    "repositories",
    "internal_targets",
    "endpoint",
    "method",
    "url",
    "events",
    "business_unit",
    "is_active",
    "secret_prefix",
    "last_success_at",
    "last_failure_at",
    "run_id",
    "sandbox_attached",
    "description",
    "impact",
    "technical_analysis",
    "evidence",
    "assumptions",
    "remediation_steps",
    "fix_pr_eligible",
    "fix_pr_reason",
    "fix_pr_url",
    "poc_description",
    "poc_script_code",
    "code_file",
    "code_locations",
    "code_diff",
    "code_before",
    "code_after",
    "dependency_metadata",
    "fix_effort",
    "executive_summary",
    "methodology",
    "recommendations",
    "auth_status",
    "auth_failure_code",
    "auth_detail",
    "scan_scope",
    "findings",
    "duration",
    "created_at",
    "updated_at",
];
const LIST_ENVELOPE_KEYS: &[&str] = &[
    "agents",
    "audit_logs",
    "chats",
    "components",
    "connectors",
    "data",
    "deliveries",
    "docs",
    "documents",
    "domains",
    "entries",
    "events",
    "files",
    "findings",
    "integrations",
    "invitations",
    "items",
    "logs",
    "members",
    "messages",
    "policies",
    "pr_reviews",
    "repos",
    "repositories",
    "reviews",
    "runs",
    "scans",
    "schedules",
    "steps",
    "tokens",
    "uploads",
    "vulnerabilities",
    "webhooks",
    "workspaces",
];
const ENVELOPE_METADATA_KEYS: &[&str] = &[
    "count",
    "hasMore",
    "has_more",
    "limit",
    "meta",
    "nextCursor",
    "next_cursor",
    "organization_id",
    "page",
    "pageSize",
    "page_size",
    "pagination",
    "scansThisMonth",
    "stats",
    "summary",
    "total",
    "totalCount",
    "total_count",
];
fn columns(view: &str) -> Option<&'static [&'static str]> {
    match view {
        "GET /scans" => Some(&[
            "title",
            "target",
            "engagement_type",
            "scan_type",
            "status",
            "findings_count",
            "created_at",
            "id",
        ]),
        "GET /vulnerabilities" => Some(&[
            "display_number",
            "title",
            "severity",
            "status",
            "location",
            "cvss",
            "finding_type",
            "id",
        ]),
        "GET /pr-reviews" => Some(&[
            "repository",
            "pull_request",
            "branches",
            "status",
            "verdict",
            "findings",
            "updated_at",
            "id",
        ]),
        "GET /integrations" => Some(&[
            "provider",
            "account_login",
            "installation_id",
            "instance_url",
            "status",
            "repository_selection",
            "default_collection_name",
            "connected_at",
        ]),
        "GET /domains" => Some(&[
            "domain",
            "asset_type",
            "verified",
            "last_scan_at",
            "context",
            "tags",
            "business_unit",
            "id",
        ]),
        "GET /repositories" => Some(&[
            "full_name",
            "provider",
            "pr_review_enabled",
            "last_scan_at",
            "business_unit",
            "tags",
            "id",
        ]),
        "GET /knowledge" => Some(&[
            "title",
            "source_type",
            "source_id",
            "tags",
            "severity",
            "status",
            "updated_at",
            "id",
        ]),
        "GET /knowledge/repos/{repo}/entries" => Some(&[
            "title",
            "source_type",
            "source_id",
            "tags",
            "severity",
            "status",
            "updated_at",
            "id",
        ]),
        "GET /knowledge/repos" => Some(&["repo_key", "docs_count", "last_updated_at"]),
        "GET /knowledge/policies" => Some(&[
            "policy_key",
            "policy_type",
            "is_active",
            "policy_value",
            "updated_at",
            "created_at",
            "id",
        ]),
        "GET /domains/{domainId}/test-users" => Some(&[
            "label",
            "username",
            "password",
            "mfa",
            "verification",
            "login_url",
            "updated_at",
            "id",
        ]),
        "GET /tokens" => Some(&[
            "name",
            "type",
            "status",
            "scopes",
            "access",
            "expires_at",
            "last_used_at",
            "id",
        ]),
        "GET /chat" => Some(&["title", "status", "last_message_at", "created_at", "id"]),
        "GET /chat/{chatId}/files" => Some(&["path", "size"]),
        "GET /chat/{chatId}/findings" => Some(&[
            "title",
            "severity",
            "status",
            "location",
            "cvss",
            "filed_at",
            "created_at",
            "id",
        ]),
        "GET /domains/{domainId}/test-users/{userId}/inbox" => Some(&[
            "from",
            "subject",
            "detected_code",
            "timestamp",
            "preview",
            "id",
        ]),
        "GET /scans/{scanId}/agents" => Some(&[
            "name",
            "status",
            "task",
            "finding_count",
            "parent_id",
            "created_at",
            "id",
        ]),
        "GET /scans/{scanId}/trace" => Some(&[
            "timestamp",
            "kind",
            "tool_name",
            "status",
            "summary",
            "event_id",
        ]),
        "GET /scans/{scanId}/retests" => Some(&[
            "title",
            "severity",
            "issue_status",
            "retest_status",
            "created_at",
            "vulnerability_id",
            "retest_scan_id",
        ]),
        "GET /pr-reviews/findings" => Some(&[
            "repository",
            "pull_request",
            "pr_state",
            "title",
            "severity",
            "status",
            "created_at",
            "id",
        ]),
        "GET /vulnerabilities/{vulnerabilityId}/history" => Some(&[
            "created_at",
            "previous_status",
            "new_status",
            "snooze",
            "previous_severity",
            "new_severity",
            "note",
            "reason",
        ]),
        "GET /repositories/{repositoryId}/supply-chain/findings" => Some(&[
            "title",
            "package",
            "severity",
            "status",
            "fixed_version",
            "manifest_path",
            "direct",
            "id",
        ]),
        "GET /repositories/{repositoryId}/supply-chain/components" => Some(&[
            "name",
            "version",
            "ecosystem",
            "relationship",
            "status",
            "highest_open_severity",
            "manifest_path",
            "id",
        ]),
        "GET /schedules" => Some(&[
            "name",
            "target",
            "cron_expression",
            "timezone",
            "state",
            "last_run_status",
            "next_run_at",
            "id",
        ]),
        "GET /connectors" => Some(&[
            "name",
            "last_status",
            "last_status_checked_at",
            "created_at",
            "id",
        ]),
        "GET /organization/members" => Some(&[
            "email",
            "firstName",
            "lastName",
            "role",
            "access",
            "status",
            "joinedAt",
            "id",
        ]),
        "GET /organization/invitations" => Some(&[
            "email",
            "role",
            "access",
            "state",
            "expiresAt",
            "createdAt",
            "id",
        ]),
        "GET /webhooks" => Some(&[
            "url",
            "events",
            "is_active",
            "business_unit",
            "last_success_at",
            "last_failure_at",
            "created_at",
            "id",
        ]),
        "GET /webhooks/{webhookId}/deliveries" => Some(&[
            "event_type",
            "status",
            "response_status",
            "last_error",
            "attempts",
            "sent_at",
            "next_attempt_at",
            "id",
        ]),
        "GET /audit" => Some(&[
            "action",
            "resource_type",
            "resource_id",
            "actor_email",
            "ip_address",
            "created_at",
        ]),
        "supply_chain_totals" => Some(&[
            "repositories",
            "components",
            "findings",
            "open_issues",
            "malicious",
            "suspicious",
            "vulnerable",
        ]),
        "supply_chain_repositories" => Some(&[
            "repository",
            "components",
            "findings",
            "severity",
            "risks",
            "latest_scan",
            "policy",
            "id",
        ]),
        "chat_credentials_attached" => Some(&[
            "label",
            "username",
            "login_url",
            "mfa_method",
            "password",
            "totp",
            "test_user_id",
        ]),
        "chat_credentials_test_users" => Some(&[
            "label",
            "username",
            "domain",
            "login_url",
            "mfa_method",
            "password",
            "totp",
            "id",
        ]),
        "chat_credentials_scans" => Some(&[
            "scan_title",
            "username",
            "login_url",
            "mfa_method",
            "password",
            "totp",
            "scan_id",
        ]),
        _ => None,
    }
}
fn list_key(view: &str) -> Option<&'static str> {
    match view {
        "GET /domains/{domainId}/test-users" => Some("items"),
        "GET /chat" => Some("chats"),
        "GET /chat/{chatId}/files" => Some("files"),
        "GET /chat/{chatId}/findings" => Some("findings"),
        "GET /domains/{domainId}/test-users/{userId}/inbox" => Some("messages"),
        "GET /scans/{scanId}/agents" => Some("agents"),
        "GET /scans/{scanId}/trace" => Some("steps"),
        "GET /scans/{scanId}/retests" => Some("runs"),
        "GET /pr-reviews/findings" => Some("items"),
        "GET /vulnerabilities/{vulnerabilityId}/history" => Some("items"),
        "GET /knowledge/repos/{repo}/entries" => Some("docs"),
        "GET /repositories/{repositoryId}/supply-chain/findings" => Some("findings"),
        "GET /repositories/{repositoryId}/supply-chain/components" => Some("components"),
        "GET /schedules" => Some("schedules"),
        "GET /organization/members" => Some("members"),
        "GET /organization/invitations" => Some("invitations"),
        _ => None,
    }
}
fn detail_key(view: &str) -> Option<&'static str> {
    match view {
        "GET /chat/{chatId}" => Some("chat"),
        "GET /webhooks/{webhookId}" => Some("webhook"),
        _ => None,
    }
}

const MAX_COLUMNS: usize = 8;
pub(super) const MAX_DETAILS: usize = 36;
const MAX_SELECTOR: usize = 40;

// Columns are kept in first appearance order. A field may be scalar in one
// row and nested in another, so the host supplies both facts per occurrence.
#[derive(Deserialize)]
pub(super) struct Table {
    view: String,
    width: usize,
    numbered: bool,
    json_hint: bool,
    omit: HashSet<String>,
    rows: Vec<Vec<(String, bool, bool, usize)>>,
}

impl Table {
    pub(super) fn plan(&self) -> Value {
        let mut visible = HashSet::new();
        let mut fallback = Vec::new();
        let mut long = HashSet::new();
        let integration = self.view == "GET /integrations";
        for row in &self.rows {
            for (name, meaningful, scalar, width) in row {
                let k = name.as_str();
                if self.omit.contains(k)
                    || (integration && k == "id")
                    || (INTERNAL_COLUMNS.contains(&k) && !(integration && k == "installation_id"))
                {
                    continue;
                }
                if *meaningful {
                    visible.insert(k);
                }
                if *scalar && fallback.len() < MAX_COLUMNS && !fallback.contains(&k) {
                    fallback.push(k);
                }
                if *width > MAX_SELECTOR {
                    long.insert(k);
                }
            }
        }
        let spec = columns(&self.view);
        let mut selected = spec
            .unwrap_or(PREFERRED_KEYS)
            .iter()
            .copied()
            .filter(|k| visible.contains(k))
            .take(MAX_COLUMNS)
            .collect::<Vec<_>>();
        if spec.is_none() {
            for key in fallback {
                if selected.len() == MAX_COLUMNS {
                    break;
                }
                if !selected.contains(&key) {
                    selected.push(key);
                }
            }
        }
        let mut selectors = Vec::new();
        let mut nowrap = Vec::new();
        for key in &selected {
            if COPYABLE_SELECTOR_COLUMNS.contains(key) {
                if long.contains(key) {
                    selectors.push(key);
                } else {
                    nowrap.push(key);
                }
            }
        }
        let mut copies = Vec::new();
        if !selectors.is_empty() {
            for (index, row) in self.rows.iter().enumerate() {
                let label = ["title", "name", "label", "domain", "full_name"]
                    .into_iter()
                    .find(|name| row.iter().any(|(k, present, _, _)| *present && k == name));
                for key in &selectors {
                    if row
                        .iter()
                        .any(|(k, _, _, width)| k == *key && *width > MAX_SELECTOR)
                    {
                        copies.push(json!([index, key, label]));
                    }
                }
            }
        }
        let mut footer = format!("{} item(s).", self.rows.len());
        if self.json_hint {
            footer.push_str(" Use --json for the full records.");
        }
        let cards = self.width < 120;
        let continuation = if self.numbered { "   " } else { "  " };
        json!({"columns":selected,"labels":super::format::labels(&selected),"nowrap":nowrap,
            "selectors":selectors,"copies":copies,"cards":cards,"continuation":continuation,
            "numbered":self.numbered,"footer":footer,"cell":super::format::CELL_WIDTH})
    }
}

pub(super) fn detail(fields: &[(String, bool)]) -> Value {
    let names = fields
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !INTERNAL_COLUMNS.contains(k))
        .collect::<HashSet<_>>();
    let mut visible = Vec::new();
    for k in DETAIL_PRIORITY_KEYS
        .iter()
        .chain(PREFERRED_KEYS)
        .copied()
        .chain(fields.iter().map(|(k, _)| k.as_str()))
    {
        if visible.len() == MAX_DETAILS {
            break;
        }
        if names.contains(k) && !visible.contains(&k) {
            visible.push(k);
        }
    }
    let lossless = fields
        .iter()
        .filter_map(|(k, scalar)| {
            let key = k.as_str();
            (*scalar
                && visible.contains(&key)
                && (LOSSLESS_DETAIL_KEYS.contains(&key)
                    || key.ends_with("_token")
                    || key.ends_with("_secret")))
            .then_some(key)
        })
        .collect::<Vec<_>>();
    let omitted = names.len() - visible.len();
    let mut footer = Vec::new();
    if omitted > 0 {
        footer.push(format!(
            "{omitted} additional field(s) omitted from this view."
        ));
    }
    footer.push("Use --json for the lossless machine-readable record.".to_owned());
    let nested = visible
        .iter()
        .filter(|key| fields.iter().any(|(name, scalar)| !scalar && name == **key))
        .collect::<Vec<_>>();
    let inline = visible
        .iter()
        .filter(|key| !lossless.contains(key))
        .collect::<Vec<_>>();
    json!({"fields":visible,"inline":inline,"nested":nested,"limits":super::format::limits(),"labels":super::format::labels(&visible),"lossless":lossless,"omitted":omitted,"footer":footer})
}

pub(super) fn envelope(keys: &[(String, bool)]) -> Option<&str> {
    let mut candidates = keys.iter().filter_map(|(key, records)| {
        (*records && LIST_ENVELOPE_KEYS.contains(&key.as_str())).then_some(key.as_str())
    });
    let key = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    (matches!(key, "items" | "data")
        || keys
            .iter()
            .all(|(k, _)| k == key || ENVELOPE_METADATA_KEYS.contains(&k.as_str())))
    .then_some(key)
}

pub(super) fn view(name: &str) -> Value {
    use super::cloud::View;
    let kind = match name {
        "GET /scans/{scanId}/trace" => Some(View::Trace),
        "GET /chat/{chatId}/findings" | "GET /vulnerabilities" => Some(View::Location),
        "GET /pr-reviews/findings" => Some(View::PullFinding),
        "GET /vulnerabilities/{vulnerabilityId}/history" => Some(View::History),
        "GET /repositories/{repositoryId}/supply-chain/findings" => Some(View::Package),
        "GET /schedules" => Some(View::Schedule),
        "GET /organization/members" | "GET /organization/invitations" => Some(View::Member),
        "GET /tokens" => Some(View::Token),
        "GET /scans" => Some(View::Scan),
        "GET /pr-reviews" => Some(View::Review),
        _ => None,
    };
    json!({"list":list_key(name),"detail":detail_key(name),"kind":kind,"projection":kind.map(View::fields)})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(view: &str, fields: &[&str]) -> Value {
        let row = fields
            .iter()
            .map(|key| (key.to_string(), true, true, 36))
            .collect();
        Table {
            view: view.into(),
            width: 120,
            numbered: false,
            json_hint: true,
            omit: HashSet::new(),
            rows: vec![row],
        }
        .plan()
    }

    #[test]
    fn explicit_views_hide_unlisted_and_internal_fields() {
        let p = plan(
            "GET /vulnerabilities",
            &["other", "id", "organization_id", "severity", "title"],
        );
        assert_eq!(p["columns"], json!(["title", "severity", "id"]));
        assert_eq!(p["nowrap"], json!(["id"]));
        assert_eq!(p["cards"], false);
        assert_eq!(p["footer"], "1 item(s). Use --json for the full records.");
        let p = plan(
            "GET /integrations",
            &["id", "installation_id", "user_id", "provider"],
        );
        assert_eq!(p["columns"], json!(["provider", "installation_id"]));
    }

    #[test]
    fn unknown_views_preserve_fallback_order_and_long_selectors() {
        let p = plan("", &["custom", "nested_id", "name", "organization_id"]);
        assert_eq!(p["columns"], json!(["name", "custom", "nested_id"]));
        let t = Table {
            view: "".into(),
            width: 80,
            numbered: true,
            json_hint: false,
            omit: HashSet::from(["name".into()]),
            rows: vec![vec![
                ("name".into(), true, true, 2),
                ("id".into(), true, true, 41),
                ("nested".into(), true, false, 0),
            ]],
        };
        assert_eq!(t.plan()["cards"], true);
        assert_eq!(t.plan()["continuation"], "   ");
        assert_eq!(t.plan()["footer"], "1 item(s).");
        assert_eq!(t.plan()["selectors"], json!(["id"]));
        assert_eq!(t.plan()["columns"], json!(["id"]));
    }

    #[test]
    fn detail_cap_ignores_hidden_and_prioritizes_identity() {
        let mut fields = (0..39)
            .map(|i| (format!("custom{i}"), true))
            .collect::<Vec<_>>();
        fields.extend([("user_id".into(), true), ("id".into(), true)]);
        let p = detail(&fields);
        assert_eq!(p["fields"][0], "id");
        assert_eq!(p["omitted"], 4);
        let p = detail(&[
            ("command".into(), true),
            ("key_token".into(), true),
            ("nested_secret".into(), false),
        ]);
        assert_eq!(p["lossless"], json!(["command", "key_token"]));
        assert_eq!(p["inline"], json!(["nested_secret"]));
        assert_eq!(p["nested"], p["inline"]);
    }

    #[test]
    fn ambiguous_lists_are_not_flattened() {
        let mut keys = vec![("scans".into(), true), ("total".into(), false)];
        assert_eq!(envelope(&keys), Some("scans"));
        keys.push(("other".into(), false));
        assert_eq!(envelope(&keys), None);
        keys[0].0 = "items".into();
        assert_eq!(envelope(&keys), Some("items"));
        keys.push(("scans".into(), true));
        assert_eq!(envelope(&keys), None);
        assert_eq!(view("GET /schedules")["list"], "schedules");
    }
}

fn metrics(label: &str, counts: &Value, keys: &[&str]) -> Option<String> {
    let entries = keys
        .iter()
        .filter_map(|key| {
            let n = counts[*key].as_i64()?;
            Some(format!("{} {n}", key.replace('_', " ")))
        })
        .collect::<Vec<_>>();
    (!entries.is_empty()).then(|| format!("{label}: {}.", entries.join(", ")))
}

pub(super) fn hint(view: &str, meta: &Value) -> Option<String> {
    let field = |key: &str| meta[key].as_str().map(str::trim).filter(|s| !s.is_empty());
    match view {
        "GET /scans/{scanId}/trace" => {
            let id = field("scan_id").unwrap_or("SCAN_ID");
            let mut text=format!("Inspect a complete event with `strix cloud scans trace-event {id} EVENT_ID`. Use --json for full tool arguments and results.");
            if let Some(cursor) = field("cursor").filter(|_| meta["has_more"] == true) {
                text.push_str(&format!(" Continue the same trace command with `--cursor {cursor}`. Keep its --agent-id, --tool-name, and --limit options."));
            }
            if let Some(note) = field("note") {
                text.push(' ');
                text.push_str(note);
            }
            Some(text)
        }
        "GET /scans/{scanId}/retests" => Some(format!(
            "{}/{} retest(s) complete. {} running.",
            meta["completed"].as_i64()?,
            meta["total"].as_i64()?,
            meta["running"].as_i64()?
        )),
        "GET /knowledge/repos/{repo}/entries" => {
            let mut parts = Vec::new();
            if let Some(title) = field("profile") {
                parts.push(format!("Repository profile: {title}."));
            }
            if let Some(n) = meta["policies"].as_u64() {
                parts.push(if n == 1 {
                    "1 policy applies.".to_owned()
                } else {
                    format!("{n} policies apply.")
                });
            }
            if parts.is_empty() {
                return None;
            }
            parts.push("Use --json to view the profile and policy metadata.".into());
            Some(parts.join(" "))
        }
        "GET /pr-reviews" => metrics(
            "Review counts",
            &meta["counts"],
            &[
                "all",
                "open",
                "attention",
                "merged_open",
                "passed",
                "running",
            ],
        ),
        "GET /pr-reviews/findings" => metrics(
            "Impact",
            &meta["stats"],
            &[
                "prs_reviewed",
                "issues_found",
                "critical_high_found",
                "merges_blocked",
            ],
        ),
        "GET /domains/{domainId}/test-users/{userId}/inbox" => {
            Some(format!("Inbox: {}.", field("address")?))
        }
        "GET /schedules" => {
            Some("Inspect one schedule with `strix cloud schedules get ID`.".into())
        }
        _ => None,
    }
}

#[test]
fn hints_only_include_selected_metadata() {
    let reviews = json!({"counts":{"open":3,"passed":5,"hidden":2}});
    assert_eq!(
        hint("GET /pr-reviews", &reviews).as_deref(),
        Some("Review counts: open 3, passed 5.")
    );
    let trace = json!({"scan_id":"sample","cursor":"next","has_more":true,"args":"private"});
    let message = hint("GET /scans/{scanId}/trace", &trace).unwrap();
    assert!(message.contains("sample EVENT_ID") && message.contains("--cursor next"));
    assert!(!message.contains("private"));
    assert!(hint("GET /scans/{scanId}/retests", &json!({"total":1})).is_none());
    assert_eq!(view("GET /pr-reviews")["kind"], "review");
}
