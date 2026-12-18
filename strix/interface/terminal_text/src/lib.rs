//! Rich output is assembled locally. Compile the same display rules as the
//! standalone worker so no process or transport is needed to print a label.
#[path = "../../../../reporting/src/local/session_display.rs"]
mod session_display;
mod status;
#[path = "../../../../reporting/src/local/terminal.rs"]
mod terminal;

use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyDict, PyFloat, PyInt, PyList, PyString},
};
use serde_json::json;

type Obj<'p> = Bound<'p, PyAny>;
type Record<'p> = Bound<'p, PyDict>;

#[pyfunction]
fn sanitize_terminal_text<'p>(value: &Obj<'p>) -> PyResult<Bound<'p, PyString>> {
    let text = value.str()?;
    let py = value.py();
    let Ok(raw) = text.to_str() else {
        // POSIX paths can contain surrogate escapes that are not valid UTF-8.
        // Preserve those code points using the same table on the original str.
        let table = PyDict::new(py);
        for (code, replacement) in terminal::escape_pairs() {
            table.set_item(code, replacement)?;
        }
        return Ok(text.call_method1("translate", (table,))?.cast_into()?);
    };
    if raw.as_bytes().iter().all(|b| (32..127).contains(b)) {
        return Ok(text);
    }
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        terminal::push_visible(&mut out, c);
    }
    Ok(PyString::new(py, &out))
}

#[pyfunction]
fn terminal_markup<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    value
        .py()
        .import("rich.markup")?
        .call_method1("escape", (sanitize_terminal_text(value)?,))
}

fn names<'p>(record: &Record<'p>, key: &str) -> PyResult<Bound<'p, PyList>> {
    let result = PyList::empty(record.py());
    if let Some(v) = record.get_item(key)? {
        if let Ok(items) = v.cast::<PyList>() {
            for item in items
                .iter()
                .filter(|item| item.is_instance_of::<PyString>())
            {
                result.append(item)?;
            }
        }
    }
    Ok(result)
}

fn label<'p>(record: &Record<'p>, key: &str, default: &str) -> PyResult<Bound<'p, PyString>> {
    if let Some(value) = record.get_item(key)? {
        if key == "expires_at"
            && (value.is_exact_instance_of::<PyInt>() || value.is_exact_instance_of::<PyFloat>())
            && value.is_truthy()?
        {
            return value.str();
        }
        if let Ok(text) = value.cast::<PyString>() {
            if text.is_truthy()? {
                return Ok(text.clone());
            }
        }
    }
    Ok(PyString::new(record.py(), default))
}

fn invalid_plan() -> PyErr {
    PyRuntimeError::new_err("Invalid terminal display plan")
}

#[pyfunction(signature=(console,view,record,*,show=false,external=false,path=None))]
fn print_account(
    console: &Obj<'_>,
    view: &str,
    record: &Record<'_>,
    show: bool,
    external: bool,
    path: Option<&Obj<'_>>,
) -> PyResult<()> {
    let py = console.py();
    let scopes = names(record, "scopes")?;
    let ceiling = names(record, "scope_ceiling")?;
    let values = PyDict::new(py);
    let name = label(record, "organization_name", "")?;
    let organization = if name.is_truthy()? {
        name
    } else {
        label(record, "organization_id", "")?
    };
    let email = label(record, "email", "")?;
    let expires = label(record, "expires_at", "")?;
    let platform = label(record, "app_url", "")?;
    let display: session_display::Display = serde_json::from_value(json!({
        "view":view,"show":show,"external":external,
        "granted":scopes.len(),"ceiling":ceiling.len(),
        "email":email.is_truthy()?,"organization":organization.is_truthy()?,
        "expires":expires.is_truthy()?,"platform":platform.is_truthy()?
    }))
    .map_err(|_| PyValueError::new_err("Unknown account view"))?;

    // Only these fields may be displayed. Never stringify the entire record.
    values.set_item("organization", organization)?;
    values.set_item("id", label(record, "organization_id", "unknown")?)?;
    values.set_item("device", label(record, "device_name", "this device")?)?;
    values.set_item("email", email)?;
    values.set_item("expires", expires)?;
    values.set_item("platform", platform)?;
    values.set_item("path", path)?;
    let profile = label(record, "scope_profile", "custom")?
        .call_method1("replace", ("_", " "))?
        .call_method0("title")?;
    values.set_item("profile", profile)?;
    values.set_item("scopes", scopes)?;
    values.set_item("ceiling", ceiling)?;

    let rich = py.import("rich.text")?.getattr("Text")?;
    let plan = display.lines();
    for fragments in plan.as_array().ok_or_else(invalid_plan)? {
        let line = rich.call0()?;
        for fragment in fragments.as_array().ok_or_else(invalid_plan)? {
            let style = fragment[0].as_str().ok_or_else(invalid_plan)?;
            let part = &fragment[1];
            let text = if let Some(literal) = part.as_str() {
                PyString::new(py, literal)
            } else {
                let key = part["field"].as_str().ok_or_else(invalid_plan)?;
                let mut value = values.get_item(key)?.ok_or_else(invalid_plan)?;
                if value.is_instance_of::<PyList>() {
                    value = PyString::new(py, " ").call_method1("join", (value,))?;
                }
                sanitize_terminal_text(&value)?
            };
            line.call_method1("append", (text, (!style.is_empty()).then_some(style)))?;
        }
        console.call_method1("print", (line,))?;
    }
    Ok(())
}

#[pymodule(gil_used = true)]
fn terminal_text(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sanitize_terminal_text, m)?)?;
    m.add_function(wrap_pyfunction!(terminal_markup, m)?)?;
    m.add_function(wrap_pyfunction!(print_account, m)?)?;
    status::register(m)
}
