//! Retain the original malformed text without mutating stored SDK records.
use super::*;
use pyo3::exceptions::{PyRecursionError, PyValueError};

const KEY: &str = "malformed_arguments";

#[pyfunction]
fn _reject_constant(name: &str) -> PyResult<()> {
    Err(PyValueError::new_err(format!(
        "non-standard JSON constant {name}"
    )))
}

#[pyfunction]
fn _loads_strict<'p>(text: &Item<'p>) -> PyResult<Item<'p>> {
    let py = text.py();
    let kwargs = PyDict::new(py);
    kwargs.set_item("parse_constant", wrap_pyfunction!(_reject_constant, py)?)?;
    match py
        .import("json")?
        .call_method("loads", (text,), Some(&kwargs))
    {
        Err(err) if err.is_instance_of::<PyRecursionError>(py) => {
            let converted = PyValueError::new_err("arguments are nested too deeply to parse");
            converted.set_cause(py, Some(err));
            Err(converted)
        }
        result => result,
    }
}

#[pyfunction]
fn describe_malformed_arguments(tool_name: &str, arguments: &Item<'_>) -> PyResult<Option<String>> {
    if !arguments.call_method0("strip")?.is_truthy()? {
        return Ok(None);
    }
    let detail = match _loads_strict(arguments) {
        Ok(obj) if obj.is_instance_of::<PyDict>() => return Ok(None),
        Ok(obj) => format!("expected a JSON object, got {}", obj.get_type().name()?),
        Err(err) if err.is_instance_of::<PyValueError>(arguments.py()) => {
            err.value(arguments.py()).str()?.to_string()
        }
        Err(err) => return Err(err),
    };
    Ok(Some(format!("{tool_name}: the tool call was not executed because its arguments were truncated or otherwise not valid JSON ({detail}). The response was likely cut off mid-call. Re-issue the call with complete, valid JSON arguments.")))
}

#[pyfunction]
fn repair_arguments(arguments: &Item<'_>) -> PyResult<Option<String>> {
    let py = arguments.py();
    if !arguments.is_instance_of::<PyString>() || !arguments.call_method0("strip")?.is_truthy()? {
        return Ok(Some("{}".into()));
    }
    match _loads_strict(arguments) {
        Ok(obj) if obj.is_instance_of::<PyDict>() => return Ok(None),
        Err(err) if !err.is_instance_of::<PyValueError>(py) => return Err(err),
        _ => {}
    }
    let wrapper = PyDict::new(py);
    wrapper.set_item(KEY, arguments)?;
    let kwargs = PyDict::new(py);
    kwargs.set_item("ensure_ascii", false)?;
    py.import("json")?
        .call_method("dumps", (wrapper,), Some(&kwargs))?
        .extract()
        .map(Some)
}

#[pyfunction]
fn repair_history_arguments<'p>(items: &Item<'p>) -> PyResult<History<'p>> {
    let output = PyList::empty(items.py());
    let mut changed = false;
    for item in items.try_iter()? {
        let item = item?;
        let args = if item.is_instance_of::<PyDict>() {
            if item.call_method1("get", ("type",))?.eq("function_call")? {
                Some(item.call_method1("get", ("arguments",))?)
            } else {
                None
            }
        } else if is_sdk_call(&item)? {
            Some(item.getattr("arguments")?)
        } else {
            None
        };
        if let Some(repaired) = args.as_ref().map(repair_arguments).transpose()?.flatten() {
            output.append(replace(&item, "arguments", &repaired)?)?;
            changed = true;
        } else {
            output.append(item)?;
        }
    }
    Ok((output, changed))
}

#[pyfunction]
pub(super) fn repair_input<'p>(model_input: &Item<'p>) -> PyResult<Item<'p>> {
    transform(model_input, repair_history_arguments)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add("MALFORMED_ARGUMENTS_KEY", KEY)?;
    m.add_function(wrap_pyfunction!(_reject_constant, m)?)?;
    m.add_function(wrap_pyfunction!(_loads_strict, m)?)?;
    m.add_function(wrap_pyfunction!(describe_malformed_arguments, m)?)?;
    m.add_function(wrap_pyfunction!(repair_arguments, m)?)?;
    m.add_function(wrap_pyfunction!(repair_history_arguments, m)?)?;
    m.add_function(wrap_pyfunction!(repair_input, m)?)
}
