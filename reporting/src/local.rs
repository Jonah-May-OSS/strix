//! One-shot, local-only settings and display policy. Never log the request.
mod cloud;
mod config;
mod diagnostics;
mod environment;
mod format;
mod layout;
mod links;
mod private;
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
    Private {
        path: PathBuf,
        text: String,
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
    DiagnosticHeaders {
        keys: Vec<(String, bool)>,
    },
    DiagnosticBudget {
        sizes: Vec<(usize, usize)>,
        limit: usize,
    },
    CloudRows {
        view: cloud::View,
        records: Vec<Value>,
    },
    Frequency {
        records: Vec<Value>,
    },
    Metrics {
        data: cloud::Metrics,
        limit: usize,
    },
    Pagination {
        meta: Value,
    },
    Table {
        data: layout::Table,
    },
    Detail {
        fields: Vec<(String, bool)>,
    },
    Envelope {
        keys: Vec<(String, bool)>,
    },
    ViewSchema {
        view: String,
    },
    Hint {
        view: String,
        meta: Value,
    },
    Preview {
        data: format::Nested,
    },
    Escapes,
}

fn escapes() -> Value {
    let mut out = json!({});
    for byte in 0..=159u8 {
        if char::from(byte).is_control() {
            out[byte.to_string()] = json!(format!("\\x{byte:02x}"));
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
        Request::Private { path, text } => match private::write(&path, text.as_bytes()) {
            Ok(()) => Value::Null,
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
            DisplayRequest::CloudRows { view, records } => cloud::rows(view, &records),
            DisplayRequest::Frequency { records } => cloud::frequency(&records),
            DisplayRequest::Metrics { data, limit } => data.summary(limit),
            DisplayRequest::Pagination { meta } => json!(cloud::pagination(&meta)),
            DisplayRequest::Table { data } => data.plan(),
            DisplayRequest::Detail { fields } => layout::detail(&fields),
            DisplayRequest::Envelope { keys } => json!(layout::envelope(&keys)),
            DisplayRequest::ViewSchema { view } => layout::view(&view),
            DisplayRequest::Hint { view, meta } => json!(layout::hint(&view, &meta)),
            DisplayRequest::Preview { data } => data.plan(),
            DisplayRequest::DiagnosticHeaders { keys } => diagnostics::headers(keys),
            DisplayRequest::DiagnosticBudget { sizes, limit } => diagnostics::budget(sizes, limit),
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
