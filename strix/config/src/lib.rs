//! Resolve the public settings API only after the package has its import path.
use pyo3::{exceptions::PyAttributeError, prelude::*, types::PyList};

mod budget;
mod catalog;
mod deadline;
mod documents;
mod history;
mod model_names;
mod model_policy;
mod probes;
mod providers;
mod sdk_defaults;
mod subscription;
mod validation;

const MODELS: [&str; 8] = [
    "ActionApprovalSettings",
    "ContextSettings",
    "DedupeSettings",
    "IntegrationSettings",
    "LlmSettings",
    "RuntimeSettings",
    "Settings",
    "TelemetrySettings",
];
const FUNCTIONS: [&str; 3] = ["apply_config_override", "load_settings", "persist_current"];

#[pyfunction(pass_module)]
fn __getattr__<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    if matches!(name, "StrixProvider" | "_CredentialedLitellmProvider") {
        let class = providers::provider_class(m, name)?;
        m.setattr(name, &class)?;
        return Ok(class);
    }
    let source = if MODELS.contains(&name) {
        "strix.config.settings"
    } else if FUNCTIONS.contains(&name) {
        "strix.config.loader"
    } else {
        return Err(PyAttributeError::new_err(name.to_owned()));
    };
    let value = m.py().import(source)?.getattr(name)?;
    m.setattr(name, &value)?;
    Ok(value)
}

#[pyfunction(pass_module)]
fn __dir__(m: &Bound<'_, PyModule>) -> PyResult<Vec<String>> {
    let mut keys: Vec<String> = m.dict().keys().extract()?;
    keys.extend(MODELS.into_iter().chain(FUNCTIONS).map(str::to_owned));
    keys.sort();
    keys.dedup();
    Ok(keys)
}

#[pymodule(gil_used = true)]
fn config(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    m.add_function(wrap_pyfunction!(__dir__, m)?)?;
    m.add_function(wrap_pyfunction!(validation::normalize_case, m)?)?;
    m.add_function(wrap_pyfunction!(validation::split_effort_models, m)?)?;
    model_names::register(m)?;
    history::register(m)?;
    m.add_class::<deadline::StreamDeadline>()?;
    budget::register(m)?;
    catalog::register(m)?;
    sdk_defaults::register(m)?;
    model_policy::register(m)?;
    probes::register(m)?;
    documents::register(m)?;
    subscription::register(m)?;
    let mut names = MODELS.to_vec();
    names.extend(FUNCTIONS);
    m.setattr("__all__", PyList::new(m.py(), names)?)
}

#[test]
fn public_exports_are_the_original_objects() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "config")?;
        config(&m)?;
        assert_eq!(m.getattr("__all__")?.len()?, 11);
        assert!(m
            .getattr("unknown")
            .unwrap_err()
            .is_instance_of::<PyAttributeError>(py));
        for (source, names) in [
            ("strix.config.settings", MODELS.as_slice()),
            ("strix.config.loader", FUNCTIONS.as_slice()),
        ] {
            let provider = py.import(source)?;
            for &name in names {
                assert!(m.getattr(name)?.is(provider.getattr(name)?));
                assert!(m.dict().contains(name)?);
            }
        }
        Ok(())
    })
}
