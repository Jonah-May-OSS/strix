//! Render bounded terminal data on a private pipe. Never interpret input as styles.
mod diff;
mod frames;
use crate::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const MAX_STRING: usize = 64 * 1024;
const MAX_IMAGE: usize = 2 * 1024 * 1024;
const ITEM_BYTES: usize = 512 * 1024 + MAX_IMAGE;
const STATE_BYTES: usize = 48 * 1024;

// Consume complete OSC and CSI sequences. Unrecognized controls are discarded
// individually so malformed escapes cannot swallow subsequent visible text.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    'text: while let Some(c) = chars.next() {
        if c == '\x1b' {
            let mut seq = chars.clone();
            if seq.next() == Some(']') {
                let mut osc = seq.clone();
                while let Some(ch) = osc.next() {
                    if ch == '\x07' || (ch == '\x1b' && osc.as_str().starts_with('\\')) {
                        if ch == '\x1b' {
                            osc.next();
                        }
                        chars = osc;
                        continue 'text;
                    }
                    if ch == '\x1b' {
                        break;
                    }
                }
            }
            let mut seq = chars.clone();
            if matches!(seq.next(), Some('@'..='_')) {
                let rest = seq
                    .as_str()
                    .trim_start_matches(|c| ('0'..='?').contains(&c))
                    .trim_start_matches(|c| (' '..='/').contains(&c));
                if matches!(rest.as_bytes().first(), Some(b'@'..=b'~')) {
                    chars = rest[1..].chars();
                }
            }
        } else if !c.is_control() || matches!(c, '\n' | '\t') {
            out.push(c);
            // Copy printable runs in bulk. C1 controls start with 0xc2 in UTF-8.
            let rest = chars.as_str();
            let stop = rest
                .bytes()
                .position(|b| b < 32 || b == 127 || b == 0xc2)
                .unwrap_or(rest.len());
            out.push_str(&rest[..stop]);
            chars = rest[stop..].chars();
        }
    }
    out
}

fn shorten(s: &str, limit: usize) -> String {
    let mut s = clean(s);
    if let Some((at, _)) = s.char_indices().nth(limit) {
        let omitted = s[at..].chars().count();
        s.truncate(at);
        s.push_str(&format!(
            "\n...[{omitted} characters omitted from terminal projection]"
        ));
    }
    s
}

fn copy(value: &Value, limits: Option<(usize, usize)>, depth: usize) -> Value {
    let (length, count) = limits.unwrap_or((usize::MAX, usize::MAX));
    match value {
        Value::String(s) => Value::String(match limits {
            None => clean(s),
            Some(_) if s.starts_with("data:image/") => {
                if s.len() > MAX_IMAGE {
                    "[image omitted from terminal projection]".into()
                } else {
                    clean(s)
                }
            }
            Some(_) => shorten(s, length),
        }),
        Value::Array(_) | Value::Object(_) if depth >= 8 && limits.is_some() => {
            json!("[nested value omitted from terminal projection]")
        }
        Value::Array(items) => {
            let mut result: Vec<_> = items
                .iter()
                .take(count)
                .map(|item| copy(item, limits, depth + 1))
                .collect();
            if items.len() > count {
                result.push(json!(format!(
                    "[{} items omitted from terminal projection]",
                    items.len() - count
                )))
            }
            Value::Array(result)
        }
        Value::Object(fields) => {
            let mut result: serde_json::Map<_, _> = fields
                .iter()
                .take(count)
                .map(|(key, item)| (clean(key), copy(item, limits, depth + 1)))
                .collect();
            if fields.len() > count {
                result.insert(
                    "_projection_notice".into(),
                    json!(format!(
                        "{} fields omitted from terminal projection",
                        fields.len() - count
                    )),
                );
            }
            Value::Object(result)
        }
        _ => value.clone(),
    }
}

fn project(v: &Value, chars: usize, items: usize) -> Value {
    copy(v, Some((chars, items)), 0)
}

// Collection chunk estimates use ASCII-escaped JSON, including surrogate pairs.
fn fits_item(value: &Value) -> Result<bool> {
    let json = serde_json::to_string(value)?;
    if json.len() > ITEM_BYTES {
        return Ok(false);
    }
    if json.is_ascii() {
        return Ok(true);
    }
    Ok(json
        .chars()
        .map(|c| if c.is_ascii() { 1 } else { 6 * c.len_utf16() })
        .sum::<usize>()
        <= ITEM_BYTES)
}

fn item(value: &Value) -> Result<Value> {
    let mut result = project(value, MAX_STRING, 200);
    if fits_item(&result)? {
        return Ok(result);
    }
    result = project(value, 8192, 40);
    result["projection_truncated"] = json!(true);
    if fits_item(&result)? {
        return Ok(result);
    }
    let mut summary = json!({"projection_truncated":true});
    for key in [
        "id",
        "version",
        "type",
        "agent_id",
        "timestamp",
        "title",
        "severity",
        "description",
    ] {
        if let Some(v) = value.get(key) {
            summary[key] = project(v, 8192, 10);
            if !fits_item(&summary)? {
                summary[key] = json!("[value omitted from terminal projection]")
            }
        }
    }
    Ok(summary)
}

fn reduce(state: &mut Value, fields: &[(&str, usize)]) {
    for &(name, limit) in fields {
        if let Some(v) = state.get_mut(name) {
            *v = project(v, limit, 200);
        }
    }
}

fn state(mut v: Value) -> Result<Value> {
    if !v.is_object() {
        return Err("expected state".into());
    }
    reduce(
        &mut v,
        &[
            ("instruction", 2048),
            ("error", 2048),
            ("model", 256),
            ("diff_base", 256),
            ("caido_url", 1024),
            ("viewer_url", 1024),
        ],
    );
    v["targets"] = project(&v["targets"], 128, 200);
    v["usage"] = project(&v["usage"], 256, 20);
    for m in v["messages"].as_array_mut().into_iter().flatten() {
        for (field, max_chars) in [("id", 64), ("level", 32)] {
            if let Some(Value::String(text)) = m.get_mut(field) {
                if let Some((end, _)) = text.char_indices().nth(max_chars) {
                    text.truncate(end);
                }
            }
        }
        reduce(m, &[("text", 256)])
    }
    for entry in v["connections"].as_array_mut().into_iter().flatten() {
        reduce(entry, &[("name", 64)])
    }
    if serde_json::to_vec(&v)?.len() <= STATE_BYTES {
        return Ok(v);
    }
    v["projection_truncated"] = json!(true);
    if let Some(items) = v["targets"].as_array_mut() {
        items.truncate(8)
    }
    v["targets"] = project(&v["targets"], 64, 200);
    reduce(
        &mut v,
        &[
            ("instruction", 512),
            ("error", 512),
            ("caido_url", 256),
            ("viewer_url", 256),
        ],
    );
    if let Some(messages) = v["messages"].as_array_mut() {
        messages.drain(..messages.len().saturating_sub(5));
        for m in messages {
            reduce(m, &[("text", 128)])
        }
    }
    if let Some(usage) = v["usage"].as_object_mut() {
        usage.retain(|k, _| matches!(k.as_str(), "total_tokens" | "cost"))
    }
    if serde_json::to_vec(&v)?.len() <= STATE_BYTES {
        return Ok(v);
    }
    // Retain only the control schema if a future field exhausts the budget.
    v.as_object_mut().unwrap().retain(|k, _| {
        matches!(
            k.as_str(),
            "setup_mode"
                | "pending_approvals"
                | "pending_approval_count"
                | "approval_on_timeout"
                | "scan_started"
                | "scan_state"
                | "targets"
                | "target_count"
                | "working_dir"
                | "pending_mount"
                | "instruction"
                | "scan_mode"
                | "max_budget_usd"
                | "max_turns"
                | "scope_mode"
                | "diff_base"
                | "model"
                | "usage"
                | "subscription"
                | "connections"
                | "viewer_status"
                | "error"
                | "projection_truncated"
        )
    });
    for name in ["targets", "pending_approvals"] {
        if let Some(items) = v[name].as_array_mut() {
            items.truncate(4)
        }
    }
    reduce(
        &mut v,
        &[
            ("working_dir", 256),
            ("pending_mount", 256),
            ("instruction", 128),
            ("error", 256),
        ],
    );
    v["messages"] = json!([]);
    v["caido_url"] = Value::Null;
    v["viewer_url"] = Value::Null;
    if serde_json::to_vec(&v)?.len() > STATE_BYTES {
        return Err("oversized control state".into());
    }
    Ok(v)
}

fn approvals(rows: &mut [Value]) {
    for (i, row) in rows.iter_mut().enumerate() {
        let shown = if i == 0 { 8192 } else { 512 };
        let mut truncated = row["truncated"] == true;
        if let Some(fields) = row.as_object_mut() {
            for (name, value) in fields {
                let limit = if name == "summary" {
                    truncated |= value
                        .as_str()
                        .is_some_and(|s| clean(s).chars().count() > shown);
                    shown
                } else {
                    512
                };
                *value = project(value, limit, 200);
            }
            row["truncated"] = json!(truncated);
        }
    }
}

fn dispatch(op: &str, mut value: Value) -> Result<Value> {
    match op {
        "wire" => Ok(copy(&value, None, 0)),
        "items" => {
            let rows = value.as_array_mut().ok_or("expected terminal items")?;
            for row in rows {
                if !row.is_object() {
                    return Err("expected terminal record".into());
                }
                *row = item(row)?
            }
            Ok(value)
        }
        "agents" => {
            for agent in value.as_array_mut().ok_or("expected agents")? {
                for v in agent.as_object_mut().ok_or("expected agent")?.values_mut() {
                    *v = project(v, 256, 5)
                }
            }
            Ok(value)
        }
        "approvals" => {
            approvals(value.as_array_mut().ok_or("expected approvals")?);
            Ok(value)
        }
        _ => Err("invalid projection operation".into()),
    }
}

pub fn stream(reader: impl BufRead, mut writer: impl Write) -> Result<()> {
    for line in reader.lines() {
        let line = line?;
        let (op, payload) = line.split_once('\t').ok_or("missing operation")?;
        match op {
            "state-frame" => writer.write_all(&frames::state_frame(payload)?)?,
            "frames" => writer.write_all(&frames::render(payload)?)?,
            "snapshot-batch" => writer.write_all(&diff::batch(payload)?)?,
            "snapshot-diff" => writer.write_all(&diff::snapshot(payload)?)?,
            "single-event" => writer.write_all(&diff::single_event(payload)?)?,
            "event-diff" => writer.write_all(&diff::events(payload)?)?,
            _ => {
                let output = dispatch(op, serde_json::from_str(payload)?)?;
                serde_json::to_writer(&mut writer, &output)?;
            }
        }
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
