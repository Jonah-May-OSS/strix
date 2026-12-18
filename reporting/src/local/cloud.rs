//! Local projections for human-readable cloud reports. No service access.
use serde::{
    de::{MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Value};

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum View {
    Review,
    PullFinding,
    Location,
    History,
    Package,
    Repositories,
    Trace,
    Scan,
    Schedule,
    Member,
    Token,
    Integration,
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default().trim()
}
fn first<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .map(|key| text(&v[*key]))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn pair(a: &str, b: &str, sep: &str) -> String {
    [a, b]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(sep)
}
fn count(v: &Value) -> i64 {
    v.as_i64().unwrap_or_default()
}

fn repository(r: &Value) -> Option<Value> {
    let repo = &r["repository"];
    let s = &r["summary"];
    if !(repo.is_object() && s.is_object()) {
        return None;
    }
    let counts = &s["severity_counts"];
    let levels = ["critical", "high", "medium", "low", "info", "unknown"]
        .into_iter()
        .filter_map(|k| counts[k].as_i64().map(|n| format!("{k} {n}")))
        .collect::<Vec<_>>()
        .join(" · ");
    let risks = format!(
        "{} malicious · {} suspicious · {} vulnerable",
        count(&s["malicious_count"]),
        count(&s["suspicious_count"]),
        count(&s["vulnerable_count"])
    );
    let scan = &r["latest_supply_chain_scan"];
    let latest = if scan.is_object() {
        let status = text(&scan["status"]);
        pair(
            if status.is_empty() { "unknown" } else { status },
            text(&scan["created_at"]),
            " · ",
        )
    } else {
        "not run".into()
    };
    let policy = &s["policy"];
    let mode = if !policy.is_object() {
        "unknown".to_string()
    } else if policy["enabled"] == false {
        "disabled".into()
    } else {
        let raw = text(&policy["mode"]);
        let name = if raw.is_empty() { "monitor" } else { raw };
        if policy["pr_checks_enabled"] == false {
            format!("{name} · PR checks off")
        } else {
            name.into()
        }
    };
    Some(
        json!({"id":repo["id"],"repository":first(repo,&["full_name","name"]),
        "components":count(&s["component_count"]),"findings":count(&s["finding_count"]),
        "severity":if levels.is_empty(){"none"}else{&levels},"risks":risks,
        "latest_scan":latest,"policy":mode}),
    )
}

fn review(r: &Value, details: bool) -> Value {
    let number = match &r["pr_number"] {
        Value::Number(n) => format!("#{n}"),
        Value::String(n) => format!("#{n}"),
        _ => String::new(),
    };
    let title = pair(&number, text(&r["pr_title"]), " ");
    let mut out = json!({"repository":r["repository_full_name"],"pull_request":title});
    if details {
        if text(&out["repository"]).is_empty() {
            out["repository"] = r["repository"].clone();
        }
        let state = text(&r["pr_state"]);
        if !state.is_empty() {
            out["pull_request"] = json!(format!("{title} [{state}]"));
        }
        out["branches"] = json!(pair(
            text(&r["head_branch"]),
            text(&r["base_branch"]),
            " → "
        ));
        let total = r["findings"]["total"]
            .as_i64()
            .or_else(|| r["findings_count"].as_i64());
        let open = r["findings"]["unresolved"]["total"]
            .as_i64()
            .or_else(|| r["open_findings_count"].as_i64());
        if let Some(total) = total {
            out["findings"] = match open {
                Some(n) => json!(format!("{n} open / {total} total")),
                None => json!(total),
            };
        }
    }
    out
}

fn trace(r: &Value) -> Value {
    let f = &r["finding"];
    if f.is_object() {
        let title = f["title"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("finding");
        return json!({"summary":pair(text(&f["severity"]),title,": ")});
    }
    for (key, label) in [
        ("result", "result"),
        ("args", "arguments"),
        ("content", "message"),
    ] {
        let shape = match &r[key] {
            Value::Null => continue,
            Value::Object(m) => format!("{} field(s)", m.len()),
            Value::Array(a) => format!("{} item(s)", a.len()),
            Value::String(s) => format!("text ({} character(s))", s.chars().count()),
            Value::Bool(b) => format!("bool ({} character(s))", b.to_string().len()),
            Value::Number(n) => format!(
                "{} ({} character(s))",
                if n.is_f64() { "float" } else { "int" },
                n.to_string().len()
            ),
        };
        return json!({"summary":format!("{label}: {shape}")});
    }
    json!({})
}

fn scan(r: &Value) -> Value {
    let mut out = json!({});
    if text(&r["title"]).is_empty() && !text(&r["name"]).is_empty() {
        out["title"] = r["name"].clone();
    }
    if text(&r["id"]).is_empty() && r["scan_id"].is_string() {
        out["id"] = r["scan_id"].clone();
    }
    let mut targets = Vec::new();
    for url in list(&r["urls"]).iter().map(text).filter(|s| !s.is_empty()) {
        targets.push(url.to_owned());
    }
    for repo in list(&r["repositories"]) {
        let name = first(repo, &["full_name", "name", "url"]);
        if !name.is_empty() {
            targets.push(pair(name, text(&repo["branch"]), " @ "));
        }
    }
    for t in list(&r["internal_targets"])
        .iter()
        .map(text)
        .filter(|s| !s.is_empty())
    {
        targets.push(t.to_owned());
    }
    if r["has_code_upload"] == true {
        targets.push("uploaded source".into());
    }
    if !targets.is_empty() {
        let mut summary = targets[..targets.len().min(2)].join(" | ");
        if targets.len() > 2 {
            summary.push_str(&format!(" (+{} more)", targets.len() - 2));
        }
        out["target"] = json!(summary);
    }
    if !r["findings"]["total"].is_null() {
        out["findings_count"] = r["findings"]["total"].clone();
    }
    out
}

// Return only computed fields so the host retains column order and private
// trace payloads are never echoed back in a summary.
pub(super) fn rows(view: View, records: &[Value]) -> Value {
    Value::Array(records.iter().filter_map(|r| project(view, r)).collect())
}

fn project(view: View, r: &Value) -> Option<Value> {
    let row = match view {
        View::Repositories => return repository(r),
        View::Scan => scan(r),
        View::Schedule => schedule(r),
        View::Member => json!({"access": access(&r["scopes"])}),
        View::Token => json!({"access": access(&r["rbac_scopes"]), "status": lifecycle(r)}),
        View::Integration => {
            if text(&r["account_login"]).is_empty() && !text(&r["account_email"]).is_empty() {
                json!({"account_login":r["account_email"]})
            } else {
                json!({})
            }
        }
        View::Review | View::PullFinding => review(r, matches!(view, View::Review)),
        View::Trace => trace(r),
        View::Location => {
            let endpoint = text(&r["endpoint"]);
            let location = if endpoint.is_empty() {
                text(&r["target"]).to_owned()
            } else {
                pair(&text(&r["method"]).to_uppercase(), endpoint, " ")
            };
            json!({"location":location})
        }
        View::Package => {
            let package = pair(text(&r["package_name"]), text(&r["package_version"]), "@");
            json!({"package":package})
        }
        View::History => {
            let prev = text(&r["previous_snoozed_until"]);
            let next = text(&r["new_snoozed_until"]);
            if prev == next {
                return Some(json!({}));
            }
            let snooze = if prev.is_empty() {
                format!("set until {next}")
            } else if next.is_empty() {
                format!("cleared (was {prev})")
            } else {
                format!("{prev} → {next}")
            };
            json!({"snooze":snooze})
        }
    };
    Some(row)
}

pub(super) fn frequency(records: &[Value]) -> Value {
    let mut indexes = records
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, r)| {
            ["count", "scans", "scan_count", "total", "value"]
                .iter()
                .any(|k| r[*k].as_f64().is_some_and(|n| n > 0.0))
        })
        .take(30)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let active = !indexes.is_empty();
    if active {
        indexes.reverse()
    } else {
        indexes.extend(records.len().saturating_sub(14)..records.len());
    }
    json!({"active":active,"indexes":indexes})
}

// Preserve source order without changing serde_json's map order across other formats.
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Metrics {
    Group(#[serde(deserialize_with = "ordered")] Vec<(String, Metrics)>),
    Leaf(Value),
}
fn ordered<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, Metrics)>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = Vec<(String, Metrics)>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("metric group")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = map.next_entry()? {
                entries.push(entry);
            }
            Ok(entries)
        }
    }
    d.deserialize_map(Entries)
}
impl Metrics {
    fn visit(&self, path: &mut Vec<String>, rows: &mut Vec<Value>, limit: usize) -> usize {
        let value = match self {
            Self::Group(entries) if path.len() < 4 => {
                let mut count = 0;
                for (key, value) in entries {
                    path.push(super::format::label(key));
                    count += value.visit(path, rows, limit);
                    path.pop();
                }
                return count;
            }
            _ if rows.len() >= limit => return 1,
            Self::Group(entries) => json!(format!("{} item(s)", entries.len())),
            Self::Leaf(Value::Array(a)) if a.iter().any(|v| v.is_object() || v.is_array()) => {
                json!(format!("{} data point(s)", a.len()))
            }
            Self::Leaf(v) => v.clone(),
        };
        rows.push(json!([path, value]));
        1
    }
    pub(super) fn summary(&self, limit: usize) -> Value {
        let mut rows = Vec::new();
        let total = self.visit(&mut vec![], &mut rows, limit);
        json!({"total":total,"rows":rows})
    }
}

fn access(v: &Value) -> String {
    let items = list(v);
    if items.is_empty() {
        return "all assets".into();
    }
    let mut line = items
        .iter()
        .take(2)
        .map(|v| {
            if v.is_object() {
                let kind = text(&v["type"]);
                pair(
                    if kind.is_empty() { "scope" } else { kind },
                    text(&v["value"]),
                    ":",
                )
            } else {
                text(v).to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > 2 {
        line.push_str(&format!(" (+{} more)", items.len() - 2));
    }
    line
}

fn lifecycle(v: &Value) -> &'static str {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    if !text(&v["revoked_at"]).is_empty() {
        return "revoked";
    }
    let raw = text(&v["expires_at"]).replace(' ', "T");
    let expiry = OffsetDateTime::parse(&raw, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{raw}Z"), &Rfc3339))
        .or_else(|_| OffsetDateTime::parse(&format!("{raw}T00:00:00Z"), &Rfc3339));
    if expiry.is_ok_and(|d| d <= OffsetDateTime::now_utc()) {
        "expired"
    } else {
        "active"
    }
}

fn schedule(r: &Value) -> Value {
    let mut targets = Vec::new();
    if r["supply_chain"] == true {
        targets.push("supply chain".to_owned());
    }
    for (k, noun) in [("domain_ids", "domain"), ("repository_ids", "repo")] {
        let n = list(&r[k]).len();
        if n > 0 {
            targets.push(format!("{n} {noun}{}", if n == 1 { "" } else { "s" }));
        }
    }
    let internal = list(&r["internal_targets"]);
    if let Some(v) = internal.first() {
        let mut name = text(v).to_owned();
        if internal.len() > 1 {
            name.push_str(&format!(" (+{} more)", internal.len() - 1));
        }
        targets.push(name);
    }
    if !text(&r["connector_id"]).is_empty() {
        targets.push("network connector".into());
    }
    if targets.is_empty() {
        targets.push("no targets".into());
    }
    json!({"target":targets.join(" · "),"state":if r["isPaused"]==true{"paused"}else{"active"},
        "cron_expression":first(r,&["cron","cron_expression"])})
}

pub(super) fn pagination(meta: &Value) -> Option<String> {
    let total = meta.get("total_items").unwrap_or(&meta["total"]).as_i64();
    if let (Some(page), Some(pages)) = (meta["page"].as_i64(), meta["total_pages"].as_i64()) {
        if total == Some(0) {
            return Some("0 total.".into());
        }
        let last = pages.max(1);
        if page > last {
            let note = total.map(|n| format!("; {n} total")).unwrap_or_default();
            return Some(format!(
                "No items on page {page}{note}. Retry with `--page {last}`."
            ));
        }
        let note = total.map(|n| format!(" · {n} total")).unwrap_or_default();
        let mut msg = format!("Page {page}/{last}{note}.");
        if page >= 0 && (page < pages || meta["has_next"] == true) {
            if let Some(next) = page.checked_add(1) {
                msg.push_str(&format!(" Continue with `--page {next}`."));
            }
        }
        return Some(msg);
    }
    let total = total?;
    let offset = meta["offset"].as_i64()?;
    let limit = meta["limit"].as_i64()?.max(1);
    if total <= 0 {
        return Some("0 total.".into());
    }
    if offset >= total {
        let last = (total - 1) / limit * limit;
        return Some(format!(
            "No items at offset {offset}; {total} total. Retry with `--offset {last}`."
        ));
    }
    let end = offset.saturating_add(limit).min(total);
    let mut msg = format!("Showing {}-{end} of {total}.", offset + 1);
    if end < total {
        msg.push_str(&format!(" Continue with `--offset {end}`."));
    }
    Some(msg)
}
