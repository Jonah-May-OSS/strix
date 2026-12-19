use super::*;
use pyo3::types::PyString;

#[pyfunction]
pub fn normalize_case<'p>(value: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
    if !value.is_instance_of::<PyString>() {
        return Ok(value.clone());
    }
    value.call_method0("strip")?.call_method0("lower")
}

#[pyfunction]
pub fn split_effort_models<'p>(value: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
    let py = value.py();
    let output = PyList::empty(py);
    if value.is_none() {
        return Ok(output.into_any());
    }
    let parsed = if value.is_instance_of::<PyString>() {
        let text = value.call_method0("strip")?;
        if text.call_method1("startswith", ("[",))?.is_truthy()? {
            py.import("json")?.call_method1("loads", (text,))?
        } else {
            text.call_method1("split", (",",))?
        }
    } else {
        value.clone()
    };
    // Preserve non-list inputs for the model's normal validation errors.
    let Ok(items) = parsed.cast::<PyList>() else {
        return Ok(parsed);
    };
    for item in items.iter() {
        if item.is_instance_of::<PyString>() {
            let name = item.call_method0("strip")?;
            if name.is_truthy()? {
                output.append(name)?;
            }
        }
    }
    Ok(output.into_any())
}

#[test]
fn validators_preserve_order_and_reject_broken_json() -> PyResult<()> {
    Python::attach(|py| {
        for raw in [
            " first, ,second,first ",
            r#"[" first ", 1, "second", "first", null]"#,
        ] {
            let names = split_effort_models(&PyString::new(py, raw))?;
            assert_eq!(
                names.extract::<Vec<String>>()?,
                ["first", "second", "first"]
            );
        }
        assert!(split_effort_models(&PyString::new(py, "[invalid")).is_err());
        assert!(normalize_case(&PyString::new(py, " HIGH "))?.eq("high")?);
        assert!(normalize_case(py.None().bind(py))?.is_none());
        Ok(())
    })
}
