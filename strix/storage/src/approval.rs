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
