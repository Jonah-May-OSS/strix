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
mod terminal;
use terminal::push_visible;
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

fn escapes() -> Value {
    terminal::escape_pairs()
        .map(|(code, text)| (code.to_string(), Value::String(text)))
        .collect()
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
