//! Model metadata and provider billing diagnostics. Keep SDK imports lazy.
use pyo3::{exceptions::PyAttributeError, prelude::*};
mod context_budget;
mod transcript;
mod warmup;

#[pyfunction(pass_module)]
fn __getattr__<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    if name != "classify_provider_failure" {
        return Err(PyAttributeError::new_err(name.to_owned()));
    }
    let classifier = m
        .py()
        .import("strix.telemetry.diagnostics")?
        .getattr(name)?;
    m.setattr(name, &classifier)?;
    Ok(classifier)
}

#[pymodule(gil_used = true)]
fn llm(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let modules = py.import("sys")?.getattr("modules")?;
    let budget = PyModule::new(py, "strix.llm.context_budget")?;
    context_budget::register(&budget)?;
    transcript::register(&budget)?;
    let errors = PyModule::new(py, "strix.llm.provider_errors")?;
    errors.add(
        "ProviderFailure",
        py.import("typing")?
            .getattr("Literal")?
            .get_item("provider_quota")?,
    )?;
    errors.add_function(wrap_pyfunction!(__getattr__, &errors)?)?;
    errors.add(
        "__all__",
        vec!["ProviderFailure", "classify_provider_failure"],
    )?;
    let warm = PyModule::new(py, "strix.llm.warmup")?;
    warmup::register(&warm)?;
    for (name, child) in [
        ("warmup", warm),
        ("context_budget", budget),
        ("provider_errors", errors),
    ] {
        child.setattr("__package__", "strix.llm")?;
        modules.set_item(child.name()?, &child)?;
        m.add(name, child)?;
    }
    Ok(())
}
