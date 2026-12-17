//! Local CLI installation identity. This command never reads platform credentials.
use crate::{records, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::PathBuf,
};

#[derive(Deserialize)]
struct Request {
    directory: PathBuf,
    device_name: Option<String>,
}

#[derive(Serialize)]
struct Identity {
    client_instance_id: String,
    device_name: String,
}

fn new_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "identity entropy unavailable")?;
    // UUID version 4, RFC 9562 variant.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn default_name(id: &str) -> String {
    let platform = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        _ => "Computer",
    };
    format!(
        "{platform} CLI · {}",
        id.chars().take(8).collect::<String>()
    )
}

fn prepare(request: Request) -> Result<Value> {
    let dir = request.directory;
    if !dir.is_absolute() {
        return Err("absolute identity directory required".into());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        builder.mode(0o700);
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    builder.create(&dir)?;
    // Lock a stable sibling because atomic publication replaces the inode.
    let lock = options.open(dir.join(".cli-identity.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err("invalid identity lock".into());
    }
    lock.lock()?;
    let path = dir.join("cli-identity.json");
    let previous: Value = match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {
            serde_json::from_slice(&fs::read(&path)?).unwrap_or(Value::Null)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Value::Null,
        _ => return Err("invalid identity file".into()),
    };
    let id = match previous["client_instance_id"]
        .as_str()
        .filter(|s| s.chars().count() >= 8)
    {
        Some(s) => s.to_owned(),
        None => new_id()?,
    };
    let label = request
        .device_name
        .as_deref()
        .or_else(|| previous["device_name"].as_str())
        .unwrap_or_default();
    let mut name = label.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        name = default_name(&id);
    }
    if name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Ok(json!({"error":"device name must be 1-80 printable characters"}));
    }
    let identity = Identity {
        client_instance_id: id,
        device_name: name,
    };
    let result = serde_json::to_value(&identity)?;
    let rewrite = previous != result;
    #[cfg(unix)]
    let rewrite = {
        use std::os::unix::fs::PermissionsExt;
        rewrite || path.metadata()?.permissions().mode() & 0o777 != 0o600
    };
    if rewrite {
        records::replace(&path, &serde_json::to_string(&identity)?)?;
    }
    Ok(result)
}

pub fn run(input: impl Read, output: impl Write) -> Result<()> {
    let request = serde_json::from_reader(input)?;
    serde_json::to_writer(output, &prepare(request)?)?;
    Ok(())
}

#[cfg(test)]
mod tests;
