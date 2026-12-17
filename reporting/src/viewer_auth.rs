//! Private viewer verification state. Never return a stored token to the host.
use crate::{records, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    path: PathBuf,
    op: Operation,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Status,
    Forget,
}

fn check(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.file_name() != Some("viewer-auth.json".as_ref()) {
        return Err("invalid viewer state path".into());
    }
    Ok(())
}

fn epoch(seconds: f64) -> Option<OffsetDateTime> {
    if !seconds.is_finite() {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos((seconds * 1e9).round() as i128).ok()
}

fn expiry(value: &Value) -> Option<OffsetDateTime> {
    if let Some(seconds) = value.as_f64() {
        return epoch(seconds);
    }
    let raw = value.as_str()?;
    if let Ok(seconds) = raw.trim().parse::<f64>() {
        return epoch(seconds);
    }
    // Legacy naive ISO timestamps were stored as UTC.
    let mut text = raw.to_owned();
    if text.as_bytes().get(10) == Some(&b' ') {
        text.replace_range(10..11, "T");
    }
    if text.len() == 10 {
        text.push_str("T00:00:00");
    }
    if let Some(time) = text.get(11..) {
        if !time.contains(['+', '-', 'Z', 'z']) {
            text.push('Z');
        }
    }
    OffsetDateTime::parse(&text, &Rfc3339).ok()
}

fn active(value: &Value) -> bool {
    expiry(value).is_some_and(|end| end > OffsetDateTime::now_utc())
}

fn field<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data[key].as_str().filter(|s| !s.trim().is_empty())
}

fn read(path: &Path) -> Option<Value> {
    check(path).ok()?;
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        return None;
    }
    let data: Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    field(&data, "email")?;
    field(&data, "token")?;
    Some(data)
}

pub(super) fn save(path: &Path, base: &str, email: &str, data: &Value) -> Result<Value> {
    check(path)?;
    let email = field(data, "email").unwrap_or(email);
    let Some(token) = field(data, "token") else {
        return Err("missing verification".into());
    };
    if email.trim().is_empty() || !active(&data["expires_at"]) {
        return Err("invalid verification".into());
    }
    let stored = json!({"email":email,"token":token,"verified_at":data["expires_at"],"relay":base});
    records::replace(path, &serde_json::to_string(&stored)?)?;
    Ok(json!({"ok":true,"email":email}))
}

pub(super) fn delivery_token(path: &Path, base: &str) -> Option<String> {
    let mut record = read(path)?;
    if !active(&record["verified_at"]) || record["relay"] != base {
        return None;
    }
    match record["token"].take() {
        Value::String(token) => Some(token),
        _ => None,
    }
}

pub(super) fn status(path: PathBuf) -> Value {
    handle(Request {
        path,
        op: Operation::Status,
    })
    .unwrap_or_else(|_| json!({"verified":false,"email":null}))
}

pub(super) fn forget(path: PathBuf) -> Result<Value> {
    handle(Request {
        path,
        op: Operation::Forget,
    })
}

fn handle(req: Request) -> Result<Value> {
    check(&req.path)?;
    match req.op {
        Operation::Status => {
            let record = read(&req.path).unwrap_or_default();
            Ok(json!({"verified":active(&record["verified_at"]),"email":record["email"]}))
        }
        Operation::Forget => {
            match fs::remove_file(req.path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            Ok(json!({"ok":true}))
        }
    }
}

pub fn stream(input: impl BufRead, mut output: impl Write) -> Result<()> {
    for line in input.lines() {
        let reply = serde_json::from_str(&line?)
            .map_err(Into::into)
            .and_then(handle)
            .unwrap_or_else(|_| json!({"error":"unavailable"}));
        serde_json::to_writer(&mut output, &reply)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
