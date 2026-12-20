//! Browser-facing report access. The Python HTTP server owns the sockets.
//! Keep session credentials here, out of the report worker and access logs.
mod relay;
use super::*;
use pyo3::{
    exceptions::{PyRecursionError, PyTimeoutError},
    types::PyTuple,
};

#[pyclass(name = "_ReportHandler", module = "strix.interface.viewer", subclass)]
pub(super) struct ReportHandler;

fn native(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.interface.viewer.native")
}

fn send_json(handler: &Obj<'_>, status: u16, payload: &Obj<'_>, tag: Option<&str>) -> PyResult<()> {
    let body = handler
        .py()
        .import("json")?
        .call_method1("dumps", (payload,))?
        .call_method1("encode", ("utf-8",))?;
    json_body(handler, status, &body, tag)
}

fn json_body(handler: &Obj<'_>, status: u16, body: &Obj<'_>, tag: Option<&str>) -> PyResult<()> {
    handler.call_method1("send_response", (status,))?;
    if let Some(tag) = tag.filter(|s| !s.is_empty()) {
        handler.call_method1("send_header", ("ETag", tag))?;
    }
    handler.call_method1("send_header", ("Content-Type", "application/json"))?;
    finish_body(handler, body)
}

fn finish_body(handler: &Obj<'_>, body: &Obj<'_>) -> PyResult<()> {
    handler.call_method1("send_header", ("Content-Length", body.len()?.to_string()))?;
    handler.call_method0("end_headers")?;
    handler.getattr("wfile")?.call_method1("write", (body,))?;
    Ok(())
}

fn error(handler: &Obj<'_>, status: u16, code: &str) -> PyResult<()> {
    let payload = PyDict::new(handler.py());
    payload.set_item("error", code)?;
    send_json(handler, status, &payload, None)
}

// Only a single ASCII value can authorize a request. Never convert or
// normalize credentials before comparing them.
fn matches_token(state: &Obj<'_>, value: &Obj<'_>) -> PyResult<bool> {
    if !value.call_method0("isascii")?.is_truthy()? {
        return Ok(false);
    }
    state
        .py()
        .import("secrets")?
        .call_method1("compare_digest", (value, state.getattr("session_token")?))?
        .extract()
}

fn has_session(handler: &Obj<'_>, state: &Obj<'_>) -> PyResult<bool> {
    let headers = handler.getattr("headers")?;
    let name = state.getattr("cookie_name")?.extract::<String>()?;
    let mut candidate = None;
    for header in headers
        .call_method1("get_all", ("Cookie", PyList::empty(handler.py())))?
        .try_iter()?
    {
        let text = header?.extract::<String>()?;
        for part in text.split(';') {
            if let Some((key, value)) = part.trim().split_once('=') {
                if key == name && candidate.replace(value.to_owned()).is_some() {
                    return Ok(false);
                }
            }
        }
    }
    match candidate {
        Some(token) => matches_token(state, &pyo3::types::PyString::new(handler.py(), &token)),
        None => Ok(false),
    }
}

fn content_length(value: &str) -> Option<u128> {
    let value = value.trim();
    if value.len() > 20 || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn read_frame(handler: &Obj<'_>, limit: u128) -> PyResult<bool> {
    let py = handler.py();
    let headers = handler.getattr("headers")?;
    let lengths = headers.call_method1("get_all", ("Content-Length", PyList::empty(py)))?;
    let size = if headers.contains("Transfer-Encoding")? {
        None
    } else {
        match lengths.len()? {
            0 => Some(0),
            1 => content_length(&lengths.get_item(0)?.extract::<String>()?),
            _ => None,
        }
    };
    let Some(size) = size else {
        error(handler, 400, "invalid_length")?;
        return Ok(false);
    };
    if size > limit {
        error(handler, 413, "too_large")?;
        return Ok(false);
    }
    // Drain bounded frames before session checks, including on Windows.
    handler
        .getattr("connection")?
        .call_method1("settimeout", (10,))?;
    let bytes = match handler.getattr("rfile")?.call_method1("read", (size,)) {
        Err(e) if e.is_instance_of::<PyTimeoutError>(py) => {
            error(handler, 408, "timeout")?;
            return Ok(false);
        }
        other => other?,
    };
    if bytes.len()? as u128 != size {
        error(handler, 400, "invalid_length")?;
        return Ok(false);
    }
    handler.setattr("_raw_body", bytes)?;
    Ok(true)
}

fn snapshot(
    handler: &Obj<'_>,
    reader: &Obj<'_>,
    root: &Obj<'_>,
    kind: &str,
    query: Option<&Obj<'_>>,
) -> PyResult<()> {
    let py = handler.py();
    let previous = handler
        .getattr("headers")?
        .call_method1("get", ("If-None-Match",))?;
    let result = match query {
        Some(q) => reader.call_method1("document", (root, kind, q, previous)),
        None => reader.call_method1("snapshot", (root, kind, previous)),
    };
    let result = match result {
        Err(e)
            if e.value(py)
                .is_instance(&native(py)?.getattr("DocumentError")?)? =>
        {
            let status = e.value(py).getattr("status")?.extract()?;
            return error(handler, status, &e.value(py).str()?.to_string());
        }
        Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
            let reason = match kind {
                "transcript" => "transcript unavailable",
                "/api/findings" => "findings unavailable",
                _ => "report unavailable",
            };
            return error(handler, 503, reason);
        }
        other => other?,
    };
    let tag = result.get_item(0)?.extract::<String>()?;
    let body = result.get_item(1)?;
    if body.is_none() {
        handler.call_method1("send_response", (304,))?;
        handler.call_method1("send_header", ("ETag", tag))?;
        handler.call_method0("end_headers")?;
        return Ok(());
    }
    json_body(handler, 200, &body, Some(&tag))
}

fn api(handler: &Obj<'_>, state: &Obj<'_>, path: &str, query: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let authorized = has_session(handler, state)?;
    let reader = state.getattr("reader")?;
    match path {
        "/api/runs" => {
            let unlocked = authorized && native(py)?.call_method0("is_verified")?.is_truthy()?;
            return snapshot(
                handler,
                &reader,
                &state.getattr("base_dir")?,
                if unlocked { "history" } else { "locked" },
                None,
            );
        }
        "/api/auth/status" => {
            if authorized {
                return send_json(
                    handler,
                    200,
                    &native(py)?.call_method0("auth_status")?,
                    None,
                );
            }
            let status = PyDict::new(py);
            status.set_item("verified", false)?;
            status.set_item("email", py.None())?;
            return send_json(handler, 200, &status, None);
        }
        _ if !authorized => return error(handler, 403, "forbidden"),
        _ => {}
    }
    let current = state.getattr("run_dir")?;
    let runs = query.call_method1("get", ("run",))?;
    let selected = if runs.is_truthy()? {
        Some(runs.get_item(0)?)
    } else {
        None
    };
    let root = reader.call_method1("directory", (&current, selected))?;
    if root.is_none() {
        return error(handler, 404, "unknown run");
    }
    let same = root
        .call_method0("resolve")?
        .eq(current.call_method0("resolve")?)?;
    if !same && !native(py)?.call_method0("is_verified")?.is_truthy()? {
        return error(handler, 401, "unverified");
    }
    match path {
        "/api/transcript" => snapshot(handler, &reader, &root, "transcript", None),
        "/api/approvals" => {
            handler.call_method1("_approval_status", (root, same))?;
            Ok(())
        }
        _ => snapshot(handler, &reader, &root, path, Some(query)),
    }
}

fn serve_asset(handler: &Obj<'_>, state: &Obj<'_>, path: &str, query: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let decoded = py
        .import("urllib.parse")?
        .call_method1("unquote", (path,))?;
    let asset = match state.getattr("reader")?.call_method1("asset", (decoded,)) {
        Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
            return error(handler, 503, "viewer_unavailable")
        }
        other => other?,
    };
    let mime = asset.get_item(0)?.extract::<String>()?;
    let content = asset.get_item(1)?;
    handler.call_method1("send_response", (200,))?;
    handler.call_method1(
        "send_header",
        (
            "Content-Type",
            if mime.is_empty() {
                "application/octet-stream"
            } else {
                &mime
            },
        ),
    )?;
    if mime.starts_with("text/html") {
        let tokens = query.call_method1("get", ("token", PyList::empty(py)))?;
        if tokens.len()? == 1 && matches_token(state, &tokens.get_item(0)?)? {
            let name = state.getattr("cookie_name")?;
            let token = state.getattr("session_token")?;
            let attrs = state.getattr("policy")?.get_item("cookie_attributes")?;
            handler.call_method1(
                "send_header",
                ("Set-Cookie", format!("{name}={token}; {attrs}")),
            )?;
        }
    }
    finish_body(handler, &content)
}

fn get_request(handler: &Obj<'_>, parts: &Obj<'_>, path: &str) -> PyResult<()> {
    let py = handler.py();
    let state = handler.getattr("_viewer_state")?;
    if path == "/api/capabilities" {
        let payload = PyDict::new(py);
        payload.set_item("can_steer", !state.getattr("steer_handler")?.is_none())?;
        return send_json(handler, 200, &payload, None);
    }
    let is_api = path.starts_with("/api/");
    let query = py
        .import("urllib.parse")?
        .call_method1("parse_qs", (parts.getattr("query")?, !is_api))?;
    if is_api {
        api(handler, &state, path, &query)
    } else {
        serve_asset(handler, &state, path, &query)
    }
}

#[pymethods]
impl ReportHandler {
    /// Keep request errors inside the HTTP worker. Log paths without query strings.
    #[pyo3(name = "do_POST")]
    fn do_post(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let path = py
            .import("urllib.parse")?
            .call_method1("urlsplit", (slf.getattr("path")?,))?
            .getattr("path")?;
        let handle = || -> PyResult<()> {
            if slf.call_method1("_report_post", (&path,))?.is_truthy()? {
                return Ok(());
            }
            // Body limits and session checks have already succeeded. Only
            // method names from the static handler map are eligible.
            let routes = slf.getattr("_post_handlers")?;
            let Some(handler) = routes.cast::<PyDict>()?.get_item(&path)? else {
                return error(slf, 404, "unknown endpoint");
            };
            slf.call_method0(handler.cast::<pyo3::types::PyString>()?)?;
            Ok(())
        };
        let Err(err) = handle() else {
            return Ok(());
        };
        let logger = py
            .import("strix.interface.viewer.server")?
            .getattr("logger")?;
        if err.is_instance_of::<pyo3::exceptions::PyBrokenPipeError>(py) {
            logger.call_method1("debug", ("viewer client disconnected during POST %s", path))?;
            return Ok(());
        }
        if !err.is_instance_of::<PyException>(py) {
            return Err(err);
        }
        let opts = PyDict::new(py);
        opts.set_item("exc_info", err.value(py))?;
        logger.call_method(
            "exception",
            ("viewer request failed: POST %s", path),
            Some(&opts),
        )?;
        error(slf, 500, "internal error")
    }

    /// Reject empty fields and bound message size in Unicode code points.
    /// Preserve the original whitespace on accepted values.
    #[classattr]
    #[pyo3(name = "server_version")]
    const SERVER_VERSION: &'static str = "StrixViewer/1.0";

    #[classattr]
    const _STEER_MESSAGE_MAX: usize = 4000;

    /// Standalone saved reports have no live callback. Validate the body
    /// first so malformed requests retain the same 400 response.
    fn _checked_message<'p>(slf: &Bound<'p, Self>) -> PyResult<Option<(Obj<'p>, Obj<'p>)>> {
        let limit = slf.getattr("_STEER_MESSAGE_MAX")?.extract()?;
        let fields = Self::_validated_message(slf, limit)?;
        if fields.is_some()
            && slf
                .getattr("_viewer_state")?
                .getattr("steer_handler")?
                .is_none()
        {
            error(slf, 403, "steering_unavailable")?;
            return Ok(None);
        }
        Ok(fields)
    }

    fn _delivery_response(slf: &Bound<'_, Self>, delivered: &Obj<'_>) -> PyResult<()> {
        let reply = PyDict::new(slf.py());
        let success = delivered.is_truthy()?;
        reply.set_item("ok", success)?;
        if !success {
            reply.set_item("error", "not_delivered")?;
        }
        send_json(slf, 200, &reply, None)
    }

    fn _validated_message<'p>(
        slf: &Bound<'p, Self>,
        maximum: usize,
    ) -> PyResult<Option<(Obj<'p>, Obj<'p>)>> {
        let body = slf.call_method0("_read_body")?;
        let nonblank = |value: &Obj<'_>| -> PyResult<bool> {
            Ok(value.is_instance_of::<pyo3::types::PyString>()
                && value.call_method0("strip")?.is_truthy()?)
        };
        let id = body.call_method1("get", ("agent_id",))?;
        if !nonblank(&id)? {
            error(slf, 400, "invalid_agent_id")?;
            return Ok(None);
        }
        let message = body.call_method1("get", ("message",))?;
        if !nonblank(&message)? || message.len()? > maximum {
            error(slf, 400, "invalid_message")?;
            return Ok(None);
        }
        Ok(Some((id, message)))
    }

    #[pyo3(name = "do_GET")]
    fn do_get(slf: &Bound<'_, Self>) -> PyResult<()> {
        use pyo3::exceptions::{
            PyBrokenPipeError, PyConnectionAbortedError, PyConnectionResetError,
        };
        let py = slf.py();
        let parts = py
            .import("urllib.parse")?
            .call_method1("urlsplit", (slf.getattr("path")?,))?;
        let path = parts.getattr("path")?.extract::<String>()?;
        let Err(err) = get_request(slf, &parts, &path) else {
            return Ok(());
        };
        let logger = py
            .import("strix.interface.viewer.server")?
            .getattr("logger")?;
        if err.is_instance_of::<PyBrokenPipeError>(py)
            || err.is_instance_of::<PyConnectionAbortedError>(py)
            || err.is_instance_of::<PyConnectionResetError>(py)
        {
            logger.call_method1("debug", ("viewer client disconnected during %s", path))?;
            return Ok(());
        }
        if !err.is_instance_of::<PyException>(py) {
            return Err(err);
        }
        let opts = PyDict::new(py);
        opts.set_item("exc_info", err.value(py))?;
        logger.call_method(
            "exception",
            ("viewer request failed: %s", path),
            Some(&opts),
        )?;
        error(slf, 500, "internal error")
    }

    fn _approval_status(slf: &Bound<'_, Self>, run_dir: &Obj<'_>, current: bool) -> PyResult<()> {
        let py = slf.py();
        let state = slf.getattr("_viewer_state")?;
        let callback = state.getattr("approval_state")?;
        let payload = PyDict::new(py);
        payload.set_item("pending", PyList::empty(py))?;
        payload.set_item("can_decide", false)?;
        if current
            && !callback.is_none()
            && !state.getattr("approval_decide")?.is_none()
            && state
                .getattr("reader")?
                .call_method1("running", (run_dir,))?
                .is_truthy()?
            && callback.is_truthy()?
        {
            payload.call_method1("update", (callback.call0()?,))?;
        }
        send_json(slf, 200, &payload, None)
    }

    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        Self
    }

    fn end_headers(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let policy = slf.getattr("_viewer_state")?.getattr("policy")?;
        for pair in policy.get_item("headers")?.try_iter()? {
            let pair = pair?;
            slf.call_method1("send_header", (pair.get_item(0)?, pair.get_item(1)?))?;
        }
        py.import("http.server")?
            .getattr("BaseHTTPRequestHandler")?
            .call_method1("end_headers", (slf,))?;
        Ok(())
    }

    // The default access and error logs can expose the bootstrap token.
    #[pyo3(signature=(format,*args))]
    fn log_message(&self, format: &Obj<'_>, args: &Bound<'_, PyTuple>) {
        let _ = (format, args);
    }

    // Validate every decision against the active run before invoking the
    // application callback. A stale tab cannot settle another run's request.
    fn _handle_approval_decision(slf: &Bound<'_, Self>) -> PyResult<()> {
        use pyo3::types::{PyBool, PyString};
        let state = slf.getattr("_viewer_state")?;
        let decide = state.getattr("approval_decide")?;
        if decide.is_none() {
            return error(slf, 403, "approvals_unavailable");
        }
        let body = Self::_read_body(slf)?;
        let id = body.call_method1("get", ("approval_id",))?;
        let approved = body.call_method1("get", ("approved",))?;
        if !id.is_instance_of::<PyString>()
            || !id.call_method0("strip")?.is_truthy()?
            || !approved.is_instance_of::<PyBool>()
        {
            return error(slf, 400, "invalid_decision");
        }
        let requested = body.call_method1("get", ("run",))?;
        let root = state.getattr("run_dir")?;
        if (!requested.is_none() && !requested.eq(root.getattr("name")?)?)
            || !state
                .getattr("reader")?
                .call_method1("running", (root,))?
                .is_truthy()?
        {
            return error(slf, 409, "approvals_unavailable");
        }
        if !decide.call1((id, approved))?.is_truthy()? {
            return error(slf, 409, "approval_already_settled_or_unknown");
        }
        let reply = PyDict::new(slf.py());
        reply.set_item("ok", true)?;
        send_json(slf, 200, &reply, None)
    }

    // Authenticate before parsing any request-specific fields.
    fn _report_post(slf: &Bound<'_, Self>, path: &str) -> PyResult<bool> {
        if !Self::_receive_body(slf)? {
            return Ok(true);
        }
        if !Self::_has_session(slf)? {
            error(slf, 403, "forbidden")?;
            return Ok(true);
        }
        let forms = slf
            .getattr("_viewer_state")?
            .getattr("policy")?
            .get_item("relay")?
            .get_item("forms")?;
        match path {
            "/api/approvals/decide" => Self::_handle_approval_decision(slf)?,
            "/api/event" => Self::_handle_event(slf)?,
            key if forms.contains(key)? => Self::_handle_form(slf, &forms.get_item(key)?)?,
            "/api/auth/forget" => Self::_handle_forget(slf)?,
            "/api/report/send" => Self::_handle_report_send(slf)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn _handle_forget(slf: &Bound<'_, Self>) -> PyResult<()> {
        relay::forget(slf)
    }
    fn _handle_event(slf: &Bound<'_, Self>) -> PyResult<()> {
        relay::event(slf)
    }
    fn _handle_form(slf: &Bound<'_, Self>, form: &Obj<'_>) -> PyResult<()> {
        relay::form(slf, form)
    }
    fn _handle_report_send(slf: &Bound<'_, Self>) -> PyResult<()> {
        relay::report(slf)
    }

    fn _has_session(slf: &Bound<'_, Self>) -> PyResult<bool> {
        has_session(slf, &slf.getattr("_viewer_state")?)
    }

    fn _receive_body(slf: &Bound<'_, Self>) -> PyResult<bool> {
        let policy = slf.getattr("_viewer_state")?.getattr("policy")?;
        read_frame(slf, policy.get_item("post_bytes")?.extract()?)
    }

    fn _read_body<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        match py
            .import("json")?
            .call_method1("loads", (slf.getattr("_raw_body")?,))
        {
            Ok(value) if value.is_instance_of::<PyDict>() => Ok(value),
            Err(e)
                if !e.is_instance_of::<PyValueError>(py)
                    && !e.is_instance_of::<PyRecursionError>(py) =>
            {
                Err(e)
            }
            _ => Ok(PyDict::new(py).into_any()),
        }
    }

    #[pyo3(signature=(status,payload,tag=None))]
    fn _send_json(
        slf: &Bound<'_, Self>,
        status: u16,
        payload: &Obj<'_>,
        tag: Option<&str>,
    ) -> PyResult<()> {
        send_json(slf, status, payload, tag)
    }

    fn _handle_api(slf: &Bound<'_, Self>, path: &str, query: &Obj<'_>) -> PyResult<()> {
        api(slf, &slf.getattr("_viewer_state")?, path, query)
    }

    fn _handle_static(slf: &Bound<'_, Self>, path: &str, query: &Obj<'_>) -> PyResult<()> {
        serve_asset(slf, &slf.getattr("_viewer_state")?, path, query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_lengths_are_decimal_and_bounded_before_reading() {
        for invalid in [
            "",
            "  ",
            "-1",
            "+1",
            "1.0",
            "١",
            "0,0",
            "123456789012345678901",
        ] {
            assert_eq!(content_length(invalid), None);
        }
        assert_eq!(content_length(" 0012\t"), Some(12));
        assert_eq!(
            content_length("99999999999999999999"),
            Some(99_999_999_999_999_999_999)
        );
    }

    #[test]
    fn cookies_require_a_unique_ascii_value_across_all_headers() -> PyResult<()> {
        Python::attach(|py| {
            let ns = py.import("types")?.getattr("SimpleNamespace")?;
            let state = ns.call0()?;
            state.setattr("cookie_name", "viewer")?;
            state.setattr("session_token", "token")?;
            let handler = ns.call0()?;
            for (cookies, expected) in [
                (vec![], false),
                (vec!["other=token"], false),
                (vec!["other=a; viewer=token"], true),
                (vec!["viewer=token; viewer=token"], false),
                (vec!["viewer=wrong", "viewer=token"], false),
                (vec!["viewer=tökén"], false),
                (vec!["viewer=token="], false),
            ] {
                let headers = py.import("email.message")?.call_method0("Message")?;
                for cookie in cookies {
                    headers.set_item("Cookie", cookie)?;
                }
                handler.setattr("headers", headers)?;
                assert_eq!(has_session(&handler, &state)?, expected);
            }
            Ok(())
        })
    }

    #[test]
    fn framing_rejects_ambiguous_truncated_and_oversized_bodies() -> PyResult<()> {
        Python::attach(|py| {
            for (lengths, chunked, status) in [
                (vec!["1", "1"], false, 400),
                (vec!["1"], true, 400),
                (vec!["4"], false, 400),
                (vec!["99999999999999999999"], false, 413),
            ] {
                let handler = py.import("unittest.mock")?.call_method0("Mock")?;
                let headers = py.import("email.message")?.call_method0("Message")?;
                for length in lengths {
                    headers.set_item("Content-Length", length)?;
                }
                if chunked {
                    headers.set_item("Transfer-Encoding", "chunked")?;
                }
                handler.setattr("headers", headers)?;
                let input = py
                    .import("io")?
                    .call_method1("BytesIO", (PyBytes::new(py, b"x"),))?;
                handler.setattr("rfile", &input)?;
                assert!(!read_frame(&handler, 4)?);
                handler
                    .getattr("send_response")?
                    .call_method1("assert_called_once_with", (status,))?;
                if chunked || status == 413 || handler.getattr("headers")?.len()? > 1 {
                    assert!(input.call_method0("tell")?.eq(0)?);
                }
            }
            Ok(())
        })
    }

    #[test]
    fn denied_requests_do_not_open_saved_reports() -> PyResult<()> {
        Python::attach(|py| {
            let mock = py.import("unittest.mock")?.getattr("Mock")?;
            let handler = mock.call0()?;
            handler.setattr(
                "headers",
                py.import("email.message")?.call_method0("Message")?,
            )?;
            let state = mock.call0()?;
            state.setattr("cookie_name", "viewer")?;
            api(&handler, &state, "/api/transcript", &PyDict::new(py))?;
            handler
                .getattr("send_response")?
                .call_method1("assert_called_once_with", (403,))?;
            state
                .getattr("reader")?
                .getattr("directory")?
                .call_method0("assert_not_called")?;
            Ok(())
        })
    }
}
