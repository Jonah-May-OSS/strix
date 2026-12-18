//! Local update notifications and release selection. This worker has no
//! network or installer privileges and never executes the selected release.
use crate::{records, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub mod download;

const DAY: f64 = 86400.0;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Installation {
        binary: bool,
        prefix: String,
    },
    Status {
        cache: PathBuf,
        current: String,
        respect_skip: bool,
    },
    Notice {
        cache: PathBuf,
        current: String,
        binary: bool,
        prefix: String,
        interactive: bool,
    },
    Skip {
        cache: PathBuf,
        version: String,
    },
    Record {
        cache: PathBuf,
        version: String,
    },
    Release {
        current: String,
        version: String,
        system: String,
        machine: String,
    },
}

fn clean_version(raw: &str) -> &str {
    let raw = raw.trim();
    raw.strip_prefix('v').unwrap_or(raw)
}

fn parse(raw: &str) -> Option<Vec<u64>> {
    let raw = clean_version(raw);
    if raw.len() > 128 {
        return None;
    }
    raw.split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        })
        .collect()
}

fn newer(version: &str, current: &str) -> bool {
    matches!((parse(version),parse(current)),(Some(a),Some(b)) if a>b)
}

fn target(system: &str, machine: &str) -> Option<String> {
    let os = match system.to_ascii_lowercase().as_str() {
        "darwin" => "macos",
        "windows" => "windows",
        "linux" => "linux",
        _ => return None,
    };
    let arch = match machine.to_ascii_lowercase().as_str() {
        "amd64" | "x86_64" => "x86_64",
        "aarch64" | "arm64" if os != "windows" => "arm64",
        _ => return None,
    };
    Some(format!("{os}-{arch}"))
}

fn load(path: &Path) -> Result<Value> {
    if !path.is_absolute() || path.file_name().and_then(|n| n.to_str()) != Some("update-check.json")
    {
        return Err("expected absolute update cache path".into());
    }
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() || m.len() > 65536 => return Err("invalid update cache".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({})),
        Err(e) => return Err(e.into()),
        _ => {}
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({})))
}

fn status(data: &Value, current: &str, respect_skip: bool, now: f64) -> Value {
    let latest = data["latest_version"]
        .as_str()
        .filter(|s| parse(s).is_some())
        .map(clean_version);
    let fresh = latest.is_some()
        && data["checked_at"]
            .as_f64()
            .is_some_and(|t| (0.0..DAY).contains(&(now - t)));
    let available = latest.filter(|s| {
        newer(s, current)
            && (!respect_skip || data["skipped_version"].as_str().map(clean_version) != Some(*s))
    });
    json!({"fresh":fresh,"available":available})
}

fn method_for(binary: bool, prefix: &str) -> &'static str {
    let normalized = prefix.replace('\\', "/");
    if binary {
        "binary"
    } else if normalized.contains("/pipx/") || normalized.ends_with("/pipx") {
        "pipx"
    } else if normalized.contains("/uv/tools/") {
        "uv"
    } else {
        "pip"
    }
}

fn command(method: &str) -> &'static str {
    match method {
        "binary" => "strix --update",
        "pipx" => "pipx upgrade strix-agent",
        "uv" => "uv tool upgrade strix-agent",
        _ => "pip install --upgrade strix-agent",
    }
}

fn installation(binary: bool, prefix: &str) -> Value {
    let commands: serde_json::Map<_, _> = ["binary", "pipx", "uv", "pip"]
        .into_iter()
        .map(|name| (name.to_owned(), json!(command(name))))
        .collect();
    json!({"method":method_for(binary,prefix),"commands":commands})
}

// Build the entire notice from a single cache snapshot. Only validated
// version numbers and fixed command strings can enter the terminal markup.
fn notice(
    data: &Value,
    current: &str,
    binary: bool,
    prefix: &str,
    interactive: bool,
    now: f64,
) -> Value {
    let state = status(data, current, true, now);
    let Some(latest) = state["available"].as_str() else {
        return json!({});
    };
    let current = clean_version(current);
    let method = method_for(binary, prefix);
    let title = format!("[#eab308]A new version of strix is available:[/] [dim]{current}[/] [dim]→[/] [bold #22c55e]{latest}[/]");
    if interactive {
        json!({
            "version":latest, "method":method,
            "lines":["", title, "[dim]  y — update now    n — not now (ask again next run)    s — skip this version[/]"],
            "prompt":"Update strix?", "choices":["y","n","s"], "default":"n"
        })
    } else {
        let command = command(method);
        json!({"lines":[format!("{title}  [dim]·[/]  [#60a5fa]{command}[/]"), ""]})
    }
}

fn handle(request: Request, now: f64) -> Result<Value> {
    let skip = matches!(request, Request::Skip { .. });
    match request {
        Request::Installation { binary, prefix } => Ok(installation(binary, &prefix)),
        Request::Notice {
            cache,
            current,
            binary,
            prefix,
            interactive,
        } => Ok(notice(
            &load(&cache)?,
            &current,
            binary,
            &prefix,
            interactive,
            now,
        )),
        Request::Status {
            cache,
            current,
            respect_skip,
        } => Ok(status(&load(&cache)?, &current, respect_skip, now)),
        Request::Record { cache, version } | Request::Skip { cache, version } => {
            if parse(&version).is_none() {
                return Err("invalid release".into());
            }
            let mut data = load(&cache)?;
            if skip {
                data["skipped_version"] = json!(version);
            } else {
                data["latest_version"] = json!(version);
                data["checked_at"] = json!(now);
            }
            records::replace(&cache, &data.to_string())?;
            Ok(json!({"saved":true}))
        }
        Request::Release {
            version,
            current,
            system,
            machine,
        } => {
            if parse(&version).is_none() {
                return Err("invalid release".into());
            }
            let clean = clean_version(&version);
            Ok(
                json!({"version":clean,"newer":current=="unknown"||newer(clean,&current),
                      "target":target(&system,&machine)}),
            )
        }
    }
}

pub fn run(input: impl Read, output: impl Write) -> Result<()> {
    let request = serde_json::from_reader(input.take(65536))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64();
    serde_json::to_writer(output, &handle(request, now)?)?;
    Ok(())
}

#[cfg(test)]
mod tests;
