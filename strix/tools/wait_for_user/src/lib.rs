//! Public package export. Resolve after Python initializes the package path.
use pyo3::{exceptions::PyAttributeError, prelude::*};

#[pyfunction(pass_module)]
fn __getattr__<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    if name != "wait_for_user" {
        return Err(PyAttributeError::new_err(name.to_owned()));
    }
    let value = m
        .py()
        .import("strix.tools.wait_for_user.tool")?
        .getattr(name)?;
    m.setattr(name, &value)?;
    Ok(value)
}

#[pymodule(gil_used = true)]
fn wait_for_user(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    m.add("__all__", vec!["wait_for_user"])
}
