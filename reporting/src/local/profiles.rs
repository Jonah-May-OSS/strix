//! Application profile files. Only the short-lived local worker sees records.
use super::private;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Read,
    Status,
    Scopes { fields: Map<String, Value> },
    Save { record: Map<String, Value> },
    Remove,
}

fn load(path: &Path) -> io::Result<Map<String, Value>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(e),
        Ok(meta) if !meta.is_file() => return Err(io::ErrorKind::InvalidInput.into()),
        Ok(_) => (),
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn valid(record: &Value, subscription: bool) -> bool {
    let present = |field: &str| record[field].as_str().is_some_and(|s| !s.trim().is_empty());
    if subscription {
        record["type"] == "oauth" && ["access", "refresh", "account_id"].into_iter().all(present)
    } else {
        present("api_token")
    }
}

fn status(data: &Map<String, Value>) -> Value {
    let mut public = json!({
        "signed_in":true,
        "email":data.get("email").and_then(Value::as_str).unwrap_or("unknown"),
        "organization_id":data.get("organization_id").and_then(Value::as_str),
        "organization_name":data.get("organization_name").and_then(Value::as_str),
        "expires_at":data.get("expires_at").filter(|value| value.is_number() || value.as_str().is_some_and(|s| !s.is_empty())),
        "scopes":data.get("scopes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>()
    });
    if let Some(url) = data
        .get("app_url")
        .and_then(Value::as_str)
        .filter(|url| !url.is_empty())
    {
        public["app_url"] = json!(url);
    }
    json!({"record":{"public":public,"scope_profile":data.get("scope_profile").and_then(Value::as_str)}})
}

pub(super) fn apply(path: &Path, action: Action) -> io::Result<Value> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let subscription = match path.file_name().and_then(|s| s.to_str()) {
        Some("subscription-auth.json") => true,
        Some("platform-auth.json") => false,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if subscription && matches!(action, Action::Status | Action::Scopes { .. }) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut data = match load(path) {
        Ok(map) => map,
        Err(_) if matches!(action, Action::Read | Action::Status) => return Ok(Value::Null),
        // A platform profile owns its whole file. Never discard unknown sibling providers.
        Err(e) if !subscription && e.kind() == io::ErrorKind::InvalidData => Map::new(),
        Err(e) => return Err(e),
    };
    match action {
        Action::Status | Action::Scopes { .. } => {
            if !data
                .get("api_token")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
            {
                return Ok(Value::Null);
            }
            let Action::Scopes { fields } = action else {
                return Ok(status(&data));
            };
            for (name, value) in fields {
                match name.as_str() {
                    "scope_profile" if value.is_string() => (),
                    "scopes" | "requested_scopes" | "scope_ceiling"
                        if value
                            .as_array()
                            .is_some_and(|items| items.iter().all(Value::is_string)) => {}
                    _ => return Err(io::ErrorKind::InvalidInput.into()),
                }
                data.insert(name, value);
            }
        }
        Action::Read => {
            let record = if subscription {
                data.remove("codex").unwrap_or_default()
            } else {
                Value::Object(data)
            };
            return Ok(if valid(&record, subscription) {
                json!({"record":record})
            } else {
                Value::Null
            });
        }
        Action::Save { record } => {
            if subscription {
                data.insert("codex".into(), Value::Object(record));
            } else {
                data = record;
            }
        }
        Action::Remove => {
            if subscription && data.remove("codex").is_none() {
                return Ok(Value::Null);
            }
            if !subscription || data.is_empty() {
                return match fs::remove_file(path) {
                    Ok(()) => Ok(Value::Null),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
                    Err(e) => Err(e),
                };
            }
        }
    }
    private::write(path, &serde_json::to_vec_pretty(&data)?)?;
    Ok(Value::Null)
}
