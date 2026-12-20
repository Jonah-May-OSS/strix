//! Bounded previews with an optional asynchronous storage callback.
#[path = "../../../await_sdk.rs"]
mod await_sdk;
use pyo3::{
    prelude::*,
    types::{PyDict, PyString},
};

const DIRECTORY: &str = "/workspace/.tool-output";
const NOTICE:&str="[... {lines} lines ({bytes} bytes) truncated — full output saved to {path} in the sandbox; read it with exec_command (e.g. `sed -n`, `grep`, `cat`) ...]";
type Object = Py<PyAny>;

#[pyfunction(pass_module,signature=(writer))]
fn configure_spill_writer(m: &Bound<'_, PyModule>, writer: &Bound<'_, PyAny>) -> PyResult<()> {
    m.setattr("_writer", writer)
}

struct Preview {
    parts: Object,
    write: Option<Object>,
}

fn prepare(
    py: Python<'_>,
    text: &Object,
    max_lines: i64,
    max_bytes: i64,
) -> PyResult<Option<Preview>> {
    let storage = py.import("strix.storage")?;
    let opts = PyDict::new(py);
    opts.set_item(
        "notice_templates",
        (NOTICE, storage.getattr("TRUNCATION_NOTICE")?),
    )?;
    opts.set_item("sample_path", format!("{DIRECTORY}/{}.txt", "0".repeat(32)))?;
    let parts = storage.call_method("head_tail", (text, max_lines, max_bytes), Some(&opts))?;
    if parts.is_none() {
        return Ok(None);
    }
    let writer = py.import("strix.tools.output_store")?.getattr("_writer")?;
    let write = if writer.is_none() {
        None
    } else {
        let id = py.import("uuid")?.call_method0("uuid4")?.getattr("hex")?;
        Some(writer.call1((id, text))?.unbind())
    };
    Ok(Some(Preview {
        parts: parts.unbind(),
        write,
    }))
}

fn render(parts: &Bound<'_, PyAny>, path: Option<Object>) -> PyResult<Object> {
    let py = parts.py();
    let storage = py.import("strix.storage")?;
    let fields = PyDict::new(py);
    fields.set_item("lines", parts.get_item(2)?)?;
    fields.set_item("bytes", parts.get_item(3)?)?;
    let template = match path {
        Some(path) if !path.is_none(py) => {
            fields.set_item("path", path)?;
            PyString::new(py, NOTICE).into_any()
        }
        _ => storage.getattr("TRUNCATION_NOTICE")?,
    };
    let notice = template.call_method("format", (), Some(&fields))?;
    Ok(storage
        .call_method1(
            "join_preview",
            (parts.get_item(0)?, parts.get_item(1)?, notice),
        )?
        .unbind())
}

#[pyfunction(signature=(text,*,max_lines,max_bytes))]
async fn bound_and_store(text: Object, max_lines: i64, max_bytes: i64) -> PyResult<Object> {
    let Some(preview) = Python::attach(|py| prepare(py, &text, max_lines, max_bytes))? else {
        return Ok(text);
    };
    let path = match preview.write {
        Some(op) => Some(await_sdk::wait(op).await?),
        None => None,
    };
    Python::attach(|py| render(preview.parts.bind(py), path))
}

fn context(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    py.import("strix.agents.factory")?
        .call_method0("load_settings")?
        .getattr("context")
}

#[pyfunction]
fn tool_output_limits(py: Python<'_>) -> PyResult<(i64, i64)> {
    let config = context(py)?;
    Ok((
        config.getattr("tool_output_max_lines")?.extract()?,
        config.getattr("tool_output_max_bytes")?.extract()?,
    ))
}

#[pyfunction]
async fn bound_result(result: Object) -> PyResult<Object> {
    if !Python::attach(|py| result.bind(py).is_instance_of::<PyString>()) {
        return Ok(result);
    }
    let (lines, bytes) = Python::attach(tool_output_limits)?;
    bound_and_store(result, lines, bytes).await
}

#[pyfunction]
fn format_tool_error<'p>(exc: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
    let py = exc.py();
    let text = exc.str()?;
    let message = if text.is_truthy()? {
        text.into_any()
    } else {
        exc.get_type().getattr("__name__")?
    };
    let (lines, bytes) = tool_output_limits(py)?;
    let opts = PyDict::new(py);
    opts.set_item("max_lines", lines)?;
    opts.set_item("max_bytes", bytes)?;
    py.import("strix.storage")?
        .call_method("bound_text", (message,), Some(&opts))
}

/// Report locations and messages only. Avoid dumping the rejected input.
#[pyfunction]
fn format_validation_error(tool_name: &str, exc: &Bound<'_, PyAny>) -> PyResult<String> {
    let mut parts = Vec::new();
    for issue in exc.call_method0("errors")?.try_iter()? {
        let issue = issue?;
        let mut path = Vec::new();
        if let Some(loc) = issue.cast::<PyDict>()?.get_item("loc")? {
            for key in loc.try_iter()? {
                path.push(key?.str()?.to_string());
            }
        }
        let path = path.join(".");
        let msg = issue.call_method1("get", ("msg", "invalid"))?;
        parts.push(if path.is_empty() {
            msg.to_string()
        } else {
            format!("{path}: {msg}")
        });
    }
    Ok(format!(
        "{tool_name}: invalid arguments — {}",
        parts.join("; ")
    ))
}

#[pyfunction]
fn apply_output_cap(parsed: &Bound<'_, PyDict>) -> PyResult<()> {
    let ceiling = context(parsed.py())?.getattr("tool_output_max_tokens")?;
    if let Some(request) = parsed.get_item("max_output_tokens")? {
        if request.is_instance_of::<pyo3::types::PyInt>() && request.le(&ceiling)? {
            return Ok(());
        }
    }
    parsed.set_item("max_output_tokens", ceiling)
}

#[pymodule(gil_used = true)]
fn output_store(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let storage = py.import("strix.storage")?;
    m.add("WORKSPACE_SPILL_DIR", DIRECTORY)?;
    m.add("bound_text", storage.getattr("bound_text")?)?;
    m.add("_writer", py.None())?;
    m.add_function(wrap_pyfunction!(configure_spill_writer, m)?)?;
    m.add_function(wrap_pyfunction!(tool_output_limits, m)?)?;
    m.add_function(wrap_pyfunction!(bound_result, m)?)?;
    m.add_function(wrap_pyfunction!(format_tool_error, m)?)?;
    m.add_function(wrap_pyfunction!(format_validation_error, m)?)?;
    m.add_function(wrap_pyfunction!(apply_output_cap, m)?)?;
    m.add_function(wrap_pyfunction!(bound_and_store, m)?)
}

#[test]
fn plain_and_saved_notices() -> PyResult<()> {
    Python::attach(|py| {
        let parts = ("first", "last", 9, 123).into_pyobject(py)?;
        let plain = render(&parts, None)?;
        let failed = render(&parts, Some(py.None()))?;
        assert!(plain.bind(py).eq(failed)?);
        assert!(!plain.bind(py).contains(DIRECTORY)?);
        let saved = render(
            &parts,
            Some(PyString::new(py, "custom/file").into_any().unbind()),
        )?;
        let text = saved.extract::<String>(py)?;
        assert!(text.starts_with("first\n\n[... 9 lines (123 bytes) truncated"));
        assert!(text.contains("custom/file"));
        assert!(text.ends_with("\n\nlast"));
        Ok(())
    })
}
