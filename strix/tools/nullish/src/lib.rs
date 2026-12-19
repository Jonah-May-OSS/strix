//! Normalize optional filter text without coercing other value types.
use pyo3::{
    prelude::*,
    types::{PyFrozenSet, PyString},
};

const EMPTY_NAMES: [&str; 4] = ["null", "none", "nil", "undefined"];

fn placeholder(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    let lower = value.call_method0("lower")?;
    Ok(EMPTY_NAMES.contains(&lower.cast::<PyString>()?.to_string_lossy().as_ref()))
}

#[pyfunction]
fn is_nullish(value: &Bound<'_, PyAny>) -> PyResult<bool> {
    if !value.is_instance_of::<PyString>() {
        return Ok(false);
    }
    placeholder(&value.call_method0("strip")?)
}

#[pyfunction]
fn clean_optional<'p>(value: &Bound<'p, PyAny>) -> PyResult<Option<Bound<'p, PyAny>>> {
    if value.is_none() {
        return Ok(None);
    }
    let text = value.call_method0("strip")?;
    Ok((text.is_truthy()? && !placeholder(&text)?).then_some(text))
}

#[pymodule(gil_used = true)]
fn nullish(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("NULLISH_STRINGS", PyFrozenSet::new(m.py(), EMPTY_NAMES)?)?;
    m.add_function(wrap_pyfunction!(is_nullish, m)?)?;
    m.add_function(wrap_pyfunction!(clean_optional, m)?)?;
    Ok(())
}

#[test]
fn blank_and_placeholder_filters_are_distinct() -> PyResult<()> {
    Python::attach(|py| {
        for name in EMPTY_NAMES {
            let text = PyString::new(py, &format!("\u{1f} {}\t", name.to_uppercase()));
            assert!(is_nullish(&text)?);
            assert!(clean_optional(&text)?.is_none());
        }
        for value in [
            py.None().into_bound(py),
            PyString::new(py, "   ").into_any(),
        ] {
            assert!(!is_nullish(&value)?);
            assert!(clean_optional(&value)?.is_none());
        }
        assert!(!is_nullish(&py.import("builtins")?.call_method0("int")?)?);
        assert!(clean_optional(&PyString::new(py, "  NoneSuch  "))?
            .unwrap()
            .eq("NoneSuch")?);
        Ok(())
    })
}
