//! Render plain text for human review without letting invisible Unicode
//! direction controls change the apparent order of the approved text.
use super::*;

fn action_text<'p>(tool: &str, args: &Dict<'p>) -> PyResult<Obj<'p>> {
    let py = args.py();
    let get = |key: &str| args.call_method1("get", (key, ""));
    let format = |s: &str| PyString::new(py, s);
    match tool {
        "apply_patch" => return Ok(get("input")?.str()?.into_any()),
        "exec_command" => return Ok(get("cmd")?.str()?.into_any()),
        "write_stdin" => return Ok(get("chars")?.str()?.into_any()),
        "call_mcp" => {
            let mut arguments = get("arguments")?;
            if !arguments.is_truthy()? {
                arguments = PyDict::new(py).into_any();
            }
            let kw = PyDict::new(py);
            kw.set_item("ensure_ascii", false)?;
            kw.set_item("default", py.get_type::<PyString>())?;
            let json = py
                .import("json")?
                .call_method("dumps", (arguments,), Some(&kw))?;
            return format("{}.{} {}")
                .call_method1("format", (get("connection")?, get("tool")?, json));
        }
        _ => {}
    }
    let mut request = format("{} {}").call_method1("format", (get("method")?, get("url")?))?;
    let forwarded = get("captured_credentials_sent_to_another_host")?;
    if forwarded.is_truthy()? {
        let headers = format(", ").call_method1("join", (forwarded.get_item("headers")?,))?;
        request = format("{}\nSends the {} captured from {} to {}").call_method1(
            "format",
            (
                request,
                headers,
                forwarded.get_item("captured_from")?,
                forwarded.get_item("sent_to")?,
            ),
        )?;
    }
    let body = get("body")?;
    if !body.is_truthy()? {
        return Ok(request);
    }
    let notice = if get("body_truncated")?.is_truthy()? {
        "\n[body cut here: the rest is sent but not shown]"
    } else {
        ""
    };
    format("{}\n\n{}{}").call_method1("format", (request, body, notice))
}

#[pyfunction]
pub(super) fn approval_summary<'p>(tool: &str, args: &Dict<'p>) -> PyResult<Obj<'p>> {
    let text = action_text(tool, args)?;
    // Translate on the Python string to preserve surrogate-escaped file names.
    if text.call_method0("isascii")?.is_truthy()? {
        return Ok(text);
    }
    let table = PyDict::new(args.py());
    for code in (0x200b..=0x200f)
        .chain(0x202a..=0x202e)
        .chain(0x2060..=0x2069)
        .chain([0xfeff])
    {
        table.set_item(code, format!("\\u{code:04x}"))?;
    }
    text.call_method1("translate", (table,))
}

#[test]
fn display_keeps_warnings_and_escapes_bidi_marks() -> PyResult<()> {
    Python::attach(|py| {
        let args = PyDict::new(py);
        args.set_item("body", "α\u{202e}β")?;
        args.set_item("body_truncated", true)?;
        let summary = approval_summary("request", &args)?.extract::<String>()?;
        assert!(summary.contains("α\\u202eβ"));
        assert!(summary.ends_with("[body cut here: the rest is sent but not shown]"));
        Ok(())
    })
}

/// Treat model output as untrusted. No missing, extra or coerced fields.
#[pyfunction]
pub(super) fn parse_approval<'p>(
    content: &Obj<'p>,
    categories: &Obj<'p>,
) -> PyResult<(bool, Obj<'p>, Obj<'p>)> {
    use pyo3::exceptions::{PyTypeError, PyValueError};
    let raw = content
        .py()
        .import("json")?
        .call_method1("loads", (content,))?;
    let data = raw
        .cast::<PyDict>()
        .map_err(|_| PyTypeError::new_err("Invalid approval JSON object"))?;
    if data.len() != 3
        || !data.contains("risky")?
        || !data.contains("category")?
        || !data.contains("reason")?
    {
        return Err(PyValueError::new_err("Invalid approval JSON object"));
    }
    let risky = raw.get_item("risky")?;
    if !risky.is_instance_of::<pyo3::types::PyBool>() {
        return Err(PyTypeError::new_err("Invalid risky decision"));
    }
    let category = raw.get_item("category")?;
    if !category.is_instance_of::<PyString>() || !categories.contains(&category)? {
        return Err(PyValueError::new_err("Invalid risk category"));
    }
    let reason = raw.get_item("reason")?;
    if !reason.is_instance_of::<PyString>() {
        return Err(PyValueError::new_err("Invalid approval reason"));
    }
    let text = reason.call_method0("strip")?;
    if !text.is_truthy()? {
        return Err(PyValueError::new_err("Invalid approval reason"));
    }
    Ok((risky.is_truthy()?, category, text))
}

#[pyfunction]
pub(super) fn approval_text<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = response.py();
    let message = py
        .import("openai.types.responses")?
        .getattr("ResponseOutputMessage")?;
    let parts = PyList::empty(py);
    for item in response.getattr("output")?.try_iter()? {
        let item = item?;
        if !item.is_instance(&message)? {
            continue;
        }
        for chunk in item.getattr("content")?.try_iter()? {
            let chunk = chunk?;
            if chunk.getattr("type")?.eq("output_text")? {
                parts.append(chunk.getattr("text")?)?;
            }
        }
    }
    PyString::new(py, "").call_method1("join", (parts,))
}

/// Never expose a mutable pending request to a sink or UI.
#[pyfunction]
pub(super) fn pending_approvals<'p>(pending: &Dict<'p>) -> PyResult<Vec<Obj<'p>>> {
    let copy = pending.py().import("copy")?.getattr("deepcopy")?;
    pending
        .values()
        .iter()
        .map(|item| copy.call1((item.getattr("event")?,)))
        .collect()
}

#[pyfunction(signature=(sink,event,event_type,**fields))]
pub(super) fn emit_approval(
    sink: &Obj<'_>,
    event: &Dict<'_>,
    event_type: &str,
    fields: Option<&Dict<'_>>,
) -> PyResult<()> {
    if sink.is_none() {
        return Ok(());
    }
    let data = event.copy()?;
    data.set_item("type", event_type)?;
    if let Some(extra) = fields {
        data.call_method1("update", (extra,))?;
    }
    let snapshot = sink
        .py()
        .import("copy")?
        .call_method1("deepcopy", (data,))?;
    sink.call1((snapshot,))?;
    Ok(())
}

#[test]
fn rejects_malformed_decisions_and_preserves_the_reason() -> PyResult<()> {
    Python::attach(|py| {
        let categories = PyList::new(py, ["safe"])?;
        for json in [
            r#"[]"#,
            r#"{"risky":0,"category":"safe","reason":"ok"}"#,
            r#"{"risky":false,"category":"safe","reason":" "}"#,
            r#"{"risky":false,"category":"other","reason":"ok"}"#,
            r#"{"risky":false,"category":"safe","reason":"ok","extra":true}"#,
        ] {
            assert!(parse_approval(&PyString::new(py, json), &categories).is_err());
        }
        let valid = PyString::new(
            py,
            r#"{"risky":false,"category":"safe","reason":" example "}"#,
        );
        let (risky, _, reason) = parse_approval(&valid, &categories)?;
        assert!(!risky && reason.eq("example")?);
        Ok(())
    })
}

#[test]
fn mutating_a_sink_snapshot_cannot_change_the_request() -> PyResult<()> {
    Python::attach(|py| {
        let out = PyList::empty(py);
        let event = PyDict::new(py);
        event.set_item("items", PyList::new(py, [1])?)?;
        emit_approval(&out.getattr("append")?, &event, "pending", None)?;
        out.get_item(0)?.get_item("items")?.call_method0("clear")?;
        assert_eq!(event.as_any().get_item("items")?.len()?, 1);
        assert!(!event.contains("type")?);
        Ok(())
    })
}
