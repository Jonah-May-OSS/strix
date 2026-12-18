//! One-shot, local-only settings and display policy. Never log the request.
mod accounts;
mod cloud;
mod config;
mod diagnostics;
mod environment;
mod format;
mod layout;
mod links;
mod presentation;
mod private;
mod profiles;
mod session_display;
mod wallet;
use crate::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{BufRead, Read, Write},
    path::PathBuf,
};

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Wallet {
        data: wallet::Query,
    },
    Environment {
        child: environment::Child,
        keys: Vec<String>,
    },
    Settings {
        data: config::Settings,
    },
    FirstRun {
        directory: PathBuf,
    },
    Profile {
        path: PathBuf,
        data: profiles::Action,
    },
    Link {
        value: String,
        trusted_origin: Option<String>,
        require_trusted_origin: bool,
    },
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum DisplayRequest {
    CallbackPage,
    ViewerPolicy,
    SessionDisplay {
        data: session_display::Display,
    },
    AccountRows {
        users: Vec<accounts::User>,
        checks: Vec<accounts::Check>,
    },
    AccountBadges {
        rows: Vec<(bool, bool)>,
    },
    DiagnosticHeaders {
        keys: Vec<(String, bool)>,
    },
    DiagnosticPolicy,
    DiagnosticDetails {
        root: diagnostics::Node,
    },
    CloudRows {
        view: cloud::View,
        records: Vec<Value>,
    },
    Frequency {
        active: Vec<bool>,
    },
    Metrics {
        data: cloud::Metrics,
    },
    Presentation {
        view: String,
        data: presentation::Node,
        meta: Value,
    },
    Table {
        data: layout::Table,
    },
    Detail {
        fields: Vec<(String, bool)>,
    },
    Previews {
        data: Vec<format::Nested>,
    },
    Escapes,
}

// Escape terminal controls, Unicode line separators, and explicit direction
// overrides. Ordinary RTL letters and emoji joiners remain readable.
const UNSAFE_RANGES: &[(u32, u32)] = &[
    (0, 31),
    (127, 159),
    (0x61c, 0x61c),
    (0x200e, 0x200f),
    (0x2028, 0x202e),
    (0x2066, 0x2069),
];

fn visible_escape(code: u32) -> String {
    if code <= 0xff {
        format!("\\x{code:02x}")
    } else {
        format!("\\u{code:04x}")
    }
}

fn push_visible(out: &mut String, c: char) {
    let code = c as u32;
    if UNSAFE_RANGES
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&code))
    {
        out.push_str(&visible_escape(code));
    } else {
        out.push(c);
    }
}

fn escapes() -> Value {
    let mut out = json!({});
    for &(lo, hi) in UNSAFE_RANGES {
        for code in lo..=hi {
            out[code.to_string()] = json!(visible_escape(code));
        }
    }
    out
}

pub fn run(input: impl Read, output: impl Write) -> Result<()> {
    let req: Request = serde_json::from_reader(input).map_err(|_| "invalid local request")?;
    let reply = match req {
        Request::Wallet { data } => data.resolve(),
        Request::Environment { child, keys } => environment::plan(child, &keys),
        Request::Settings { data } => data
            .resolve()
            .unwrap_or_else(|e| json!({"local_error":e.to_string()})),
        Request::FirstRun { directory } => json!(private::first_run(&directory).unwrap_or(false)),
        Request::Profile { path, data } => match profiles::apply(&path, data) {
            Ok(reply) => reply,
            Err(e) => json!({"local_error":e.to_string()}),
        },
        Request::Link {
            value,
            trusted_origin,
            require_trusted_origin,
        } => json!(links::allowed(
            &value,
            trusted_origin.as_deref(),
            require_trusted_origin
        )),
    };
    serde_json::to_writer(output, &reply)?;
    Ok(())
}
/// One process per CLI session for display-only operations. This request type
/// has no access to settings or file writes.
pub fn display(input: impl BufRead, mut output: impl Write) -> Result<()> {
    for line in input.lines() {
        let request: DisplayRequest =
            serde_json::from_str(&line?).map_err(|_| "invalid display request")?;
        let reply = match request {
            DisplayRequest::AccountRows { users, checks } => accounts::users(users, checks),
            DisplayRequest::AccountBadges { rows } => accounts::badges(rows),
            DisplayRequest::CloudRows { view, records } => cloud::rows(view, &records),
            DisplayRequest::Frequency { active } => cloud::frequency(&active),
            DisplayRequest::Metrics { data } => data.summary(),
            DisplayRequest::Presentation { view, data, meta } => data.plan(&view, &meta),
            DisplayRequest::Table { data } => data.plan(),
            DisplayRequest::Detail { fields } => layout::detail(&fields),
            DisplayRequest::Previews { data } => {
                Value::Array(data.into_iter().map(format::Nested::plan).collect())
            }
            DisplayRequest::DiagnosticHeaders { keys } => diagnostics::headers(keys),
            DisplayRequest::DiagnosticPolicy => diagnostics::policy(),
            DisplayRequest::DiagnosticDetails { root } => diagnostics::details(root),
            DisplayRequest::SessionDisplay { data } => data.lines(),
            DisplayRequest::ViewerPolicy => crate::viewer_launch::policy(),
            DisplayRequest::CallbackPage => json!(format::callback_page()),
            DisplayRequest::Escapes => escapes(),
        };
        serde_json::to_writer(&mut output, &reply)?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
