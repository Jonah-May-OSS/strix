//! Parse the authenticated viewer command. Serve the authenticated, read-only session.
use crate::{history, terminal, Result};
use serde_json::{json, Value};
use std::path::Path;
mod forms;
pub(crate) use forms::embedded;
mod session;
pub use session::run;

// Browsers scope cookies by host, so concurrent local viewers need a port suffix.
const COOKIE_PREFIX: &str = "strix_viewer_session_";
const COOKIE_ATTRIBUTES: &str = "Path=/; HttpOnly; SameSite=Strict";

const POST_BYTES: usize = 64 * 1024;

pub(crate) fn policy() -> Value {
    json!({
        "cookie_prefix": COOKIE_PREFIX,
        "cookie_attributes": COOKIE_ATTRIBUTES,
        "headers": strix_viewer::SESSION_HEADERS,
        "events": crate::analytics::browser_events(),
        "post_bytes": POST_BYTES,
        "relay": forms::policy()
    })
}

const USAGE: &str = "usage: strix view [-h] [--port PORT] [--host HOST] [--no-open] [run]";
const HELP: &str = r#"Open a local web view of a Strix run (live or finished).

  run          Run name under ./strix_runs (default: most recent)
  --port PORT  Port to serve on (default: an available ephemeral port)
  --host HOST  Host to bind to (default: 127.0.0.1; use 0.0.0.0 for all IPv4 interfaces)
  --no-open    Do not open the browser automatically
  -h, --help   Show this help and exit"#;

fn usage(reason: &str) -> Value {
    json!({"exit":2,"message":format!("{USAGE}\nstrix view: error: {reason}")})
}

fn launch(base: &Path, args: &[String]) -> Result<Value> {
    let mut requested = None;
    let mut host = "127.0.0.1";
    let mut port = 0u16;
    let mut open = true;
    let mut options = true;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if options && arg.starts_with('-') && arg != "-" {
            let (key, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(k, v)| (k, Some(v)));
            match key {
                "--" if inline.is_none() => options = false,
                "-h" | "--help" if inline.is_none() => {
                    return Ok(json!({"exit":0,"message":format!("{USAGE}\n\n{HELP}")}))
                }
                "--no-open" if inline.is_none() => open = false,
                "--port" => {
                    let Some(n) = inline
                        .or_else(|| args.next())
                        .and_then(|v| v.parse::<u16>().ok())
                    else {
                        return Ok(usage("--port must be an integer from 0 to 65535"));
                    };
                    port = n;
                }
                "--host" => {
                    let Some(value) = inline.or_else(|| args.next()) else {
                        return Ok(usage("--host requires a host name"));
                    };
                    if value.is_empty()
                        || value.starts_with('-')
                        || !value
                            .chars()
                            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    {
                        return Ok(usage("invalid host name or IPv4 address"));
                    }
                    host = value;
                }
                _ => {
                    return Ok(usage(&format!(
                        "unrecognized argument: {}",
                        terminal::safe(arg, false)
                    )))
                }
            }
        } else if requested.replace(arg).is_some() {
            return Ok(usage("expected at most one run name"));
        }
    }
    let mut names = Vec::new();
    if requested.is_none() {
        names = history::ordered_names(base)?;
    }
    let name = requested.or_else(|| names.first().map(String::as_str));
    if let Some(name) = name {
        let path = base.join(name);
        if Path::new(name).file_name() == Some(name.as_ref())
            && path.symlink_metadata().is_ok_and(|m| m.is_dir())
            && path
                .join("run.json")
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
        {
            let (finished, label) = strix_viewer::display_state(&path)?;
            return Ok(
                json!({"run":name,"banner":terminal::safe(name,false),"host":host,"port":port,
                "open_browser":open,"live":!finished,"state_label":label}),
            );
        }
    }
    let mut message = if let Some(name) = requested {
        names = history::ordered_names(base)?;
        format!(
            "No run named '{}' under ./strix_runs.",
            terminal::safe(name, false)
        )
    } else {
        "No runs found under ./strix_runs.".into()
    };
    if !names.is_empty() {
        message.push_str("\nAvailable runs:");
        for n in names.iter().take(20) {
            message.push_str(&format!("\n  {}", terminal::safe(n, false)));
        }
    }
    Ok(json!({"exit":1,"message":message}))
}

#[cfg(test)]
mod tests;
