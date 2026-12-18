//! Fixed-destination anonymous analytics. Neither arbitrary event fields nor
//! request headers are forwarded. Test formatting without a network client.
use crate::{tracker, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    time::Duration,
};

#[derive(Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Destination {
    Posthog,
    Scarf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    destination: Destination,
    session: String,
    event: String,
    properties: Value,
    enabled: bool,
    strict: bool,
}
const POSTHOG_KEY: &str = "phc_7rO3XRuNT5sgSKAl6HDIrWdSGh1COzxw0vxVIAR6vVZ";

fn label(value: &Value, max: usize) -> Option<&str> {
    value.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}
fn copy_labels(input: &Value, out: &mut Value, fields: &[&str]) {
    for key in fields {
        if let Some(s) = label(&input[*key], 128) {
            out[*key] = json!(s)
        }
    }
}
fn copy_bool(input: &Value, out: &mut Value, fields: &[&str]) {
    for key in fields {
        if let Some(v) = input[*key].as_bool() {
            out[*key] = json!(v)
        }
    }
}
fn named(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 160
            && !s.contains("://")
            && !s.starts_with(['/', '\\'])
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/+.:_-".contains(c))
    })
}

fn summary(p: &Value, out: &mut Value, scarf: bool) {
    copy_labels(p, out, &["auth_mode", "exit_reason"]);
    let seconds = p["duration_seconds"].as_f64().unwrap_or_default().max(0.0);
    out["duration_seconds"] = json!(seconds.round_ties_even() as u64);
    let severities = p["severities"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    out["vulnerabilities_total"] = json!(severities.len());
    for level in ["critical", "high", "medium", "low", "info"] {
        out[format!("vulnerabilities_{level}")] = json!(severities
            .iter()
            .filter(|v| v.as_str().unwrap_or("info").eq_ignore_ascii_case(level))
            .count());
    }
    if let Some(usage) = p["usage"].as_object() {
        for (name, field) in [
            ("requests", "llm_requests"),
            ("input_tokens", "llm_input_tokens"),
            ("output_tokens", "llm_output_tokens"),
            ("total_tokens", "llm_tokens"),
        ] {
            out[field] = json!(usage.get(name).and_then(Value::as_f64).unwrap_or_default() as u64);
        }
        out["llm_cost"] = json!(p["usage"]["cost"].as_f64().unwrap_or_default().max(0.0));
    }
    let mut providers = json!({});
    if let Some(rows) = p["providers"].as_object() {
        for (key, row) in rows {
            if named(&Value::String(key.clone())).is_none() || key.contains('/') {
                continue;
            }
            for field in [
                "requests",
                "input_tokens",
                "cached_tokens",
                "cost",
                "cache_misses",
                "missed_tokens",
            ] {
                if row[field].is_number() {
                    providers[key][field] = row[field].clone()
                }
            }
        }
    }
    if providers.as_object().is_some_and(|m| !m.is_empty()) {
        out["llm_providers"] = if scarf {
            json!(providers.to_string())
        } else {
            providers
        };
    }
    let skills = p["skills"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(named)
        .collect::<Vec<_>>();
    out["skills"] = if scarf {
        json!(skills.join(","))
    } else {
        json!(skills)
    };
}

// Receive only the module and class reported by the interpreter. Nested
// module paths can include application-specific names and are never emitted.
fn exception_name(value: &Value) -> Option<String> {
    let [module, class] = value.as_array()?.as_slice() else {
        return None;
    };
    let package = module.as_str()?.split('.').next()?;
    let class = class.as_str()?;
    for part in [package, class] {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
    }
    let name = if package == "builtins" {
        class.to_owned()
    } else {
        format!("{package}.{class}")
    };
    (name.len() <= 128).then_some(name)
}

fn properties(req: &Request) -> Result<Value> {
    let p = &req.properties;
    let scarf = req.destination == Destination::Scarf;
    if req.session.len() != 16 || !req.session.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid session".into());
    }
    let mut out = json!({});
    copy_labels(p, &mut out, &["os", "arch", "python", "strix_version"]);
    if scarf {
        out["session"] = json!(req.session)
    }
    match req.event.as_str() {
        "scan_started" => {
            copy_labels(p, &mut out, &["auth_mode", "scan_mode"]);
            copy_bool(
                p,
                &mut out,
                &["interactive", "has_instructions", "first_run"],
            );
            out["model"] = json!(named(&p["model"]).unwrap_or("unknown"));
            out["scan_type"] = json!(if p["is_whitebox"] == true {
                "whitebox"
            } else {
                "blackbox"
            });
        }
        "finding_reported" => {
            let severity = p["severity"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            out["severity"] = json!(match severity.as_str() {
                "critical" | "high" | "medium" | "low" | "info" => severity.as_str(),
                _ => "unknown",
            });
            let cwe = p["cwe"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            out["cwe"] = json!(if cwe
                .strip_prefix("cwe-")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                &cwe
            } else {
                "unknown"
            });
            copy_bool(p, &mut out, &["is_cve"]);
        }
        "scan_ended" => summary(p, &mut out, scarf),
        "error" => {
            copy_labels(p, &mut out, &["phase", "error_type"]);
            for key in ["exception_type", "exception_cause"] {
                if let Some(name) = exception_name(&p[key]) {
                    out[key] = json!(name);
                }
            }
        }
        _ if scarf => return Err("invalid destination".into()),
        "viewer_opened" => {
            copy_labels(p, &mut out, &["source"]);
            copy_bool(p, &mut out, &["live"]);
        }
        "viewer_feedback_submitted" => {}
        name => {
            let interaction = browser::Interaction::from_wire(name).ok_or("unknown event")?;
            interaction.project(p, &mut out);
        }
    }
    Ok(out)
}

fn encode(req: &Request) -> Result<(String, Vec<u8>)> {
    let mut props = properties(req)?;
    let version = props["strix_version"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    if req.destination == Destination::Posthog {
        props["$lib"] = json!("strix-cli");
        props["$lib_version"] = json!(version);
        props["$process_person_profile"] = json!(false);
        let envelope = json!({"api_key":POSTHOG_KEY,"event":req.event,"distinct_id":req.session,"properties":props});
        return Ok((
            "https://us.i.posthog.com/capture/".to_owned(),
            serde_json::to_vec(&envelope)?,
        ));
    }
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (key, value) in props.as_object().ok_or("invalid properties")? {
        if key == "strix_version" {
            continue;
        }
        let text = match value {
            Value::Bool(true) => "True".to_owned(),
            Value::Bool(false) => "False".to_owned(),
            Value::String(s) => s.clone(),
            _ => value.to_string(),
        };
        query.append_pair(key, &text);
    }
    let url = format!(
        "https://strix.gateway.scarf.sh/{}/{version}?{}",
        req.event,
        query.finish()
    );
    Ok((url, Vec::new()))
}

fn submit(req: Request, send: impl FnOnce(&str, &[u8], bool) -> Result<bool>) -> Result<bool> {
    if !req.enabled {
        return Ok(false);
    }
    let (url, body) = encode(&req)?;
    send(&url, &body, req.strict)
}

fn deliver(url: &str, body: &[u8], strict: bool) -> Result<bool> {
    let client = ureq::Agent::config_builder()
        .tls_config(tracker::tls_config(strict).build())
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(2)))
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    let mut request = client.post(url);
    if !body.is_empty() {
        request = request.header("Content-Type", "application/json")
    }
    Ok(request.send(body)?.status().is_success())
}

pub fn run(reader: impl Read, mut writer: impl Write) -> Result<()> {
    const LIMIT: u64 = 256 * 1024;
    let mut input = Vec::new();
    reader.take(LIMIT + 1).read_to_end(&mut input)?;
    let ok = input.len() <= LIMIT as usize
        && serde_json::from_slice::<Request>(&input)
            .is_ok_and(|r| submit(r, deliver).unwrap_or(false));
    writeln!(writer, "{ok}")?;
    writer.flush()?;
    Ok(())
}

/// Only the local launcher supplies the context. Browser events never choose
/// the destination, TLS mode, session ID, or arbitrary metadata fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ViewerContext {
    session: String,
    enabled: bool,
    strict: bool,
    properties: Value,
}

pub(crate) struct ViewerEvents {
    context: ViewerContext,
    tx: std::sync::mpsc::SyncSender<Request>,
}

impl ViewerContext {
    pub(crate) fn start(self, live: bool) -> Option<ViewerEvents> {
        if !self.enabled || !self.properties.is_object() {
            return None;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(16);
        std::thread::Builder::new()
            .name("viewer-analytics".into())
            .spawn(move || {
                for request in rx {
                    let _ = submit(request, deliver);
                }
            })
            .ok()?;
        let events = ViewerEvents { context: self, tx };
        events.queue("viewer_opened", json!({"source":"cli","live":live}));
        Some(events)
    }
}

mod browser;
pub(crate) use browser::browser_events;

impl ViewerEvents {
    fn queue(&self, event: &str, fields: Value) {
        let mut props = self.context.properties.clone();
        if let (Some(dst), Value::Object(src)) = (props.as_object_mut(), fields) {
            dst.extend(src);
            let _ = self.tx.try_send(Request {
                destination: Destination::Posthog,
                event: event.to_owned(),
                properties: props,
                enabled: self.context.enabled,
                session: self.context.session.clone(),
                strict: self.context.strict,
            });
        }
    }
    pub(crate) fn interaction(&self, body: &Value) {
        if let Some(event) = browser::Interaction::standalone(body) {
            let mut fields = json!({});
            event.project(body, &mut fields);
            self.queue(event.wire, fields);
        }
    }
    pub(crate) fn feedback(&self) {
        self.queue("viewer_feedback_submitted", json!({}));
    }
}

#[cfg(test)]
mod tests;
