//! Process-local telemetry state. Network policy and encoding live in the reporter.
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};
type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;

macro_rules! fields {
    ($py:expr, $($key:literal => $value:expr),* $(,)?) => {{
        let result = PyDict::new($py);
        $(result.set_item($key, $value)?;)*
        result
    }}
}

mod common;
mod diagnostics;
mod events;
mod logging;

fn env(py: Python<'_>, key: &str, default: &str) -> PyResult<String> {
    py.import("os")?
        .call_method1("getenv", (key, default))?
        .extract()
}

fn part<'p>(py: Python<'p>, name: &str) -> PyResult<Bound<'p, PyModule>> {
    py.import(format!("strix.telemetry.{name}"))
}

#[pyfunction(signature=(error_type,exc=None))]
fn report_error(py: Python<'_>, error_type: &str, exc: Option<&Obj<'_>>) -> PyResult<()> {
    let package = py.import("strix.telemetry")?;
    for name in ["posthog", "scarf"] {
        package
            .getattr(name)?
            .call_method1("error", (error_type, exc))?;
    }
    Ok(())
}

#[pymodule(gil_used = true)]
fn telemetry(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let modules = py.import("sys")?.getattr("modules")?;
    for name in ["_common", "events", "logging", "diagnostics"] {
        let full = format!("strix.telemetry.{name}");
        let child = PyModule::new(py, &full)?;
        match name {
            "_common" => common::register(&child)?,
            "events" => events::register(&child)?,
            "diagnostics" => diagnostics::register(&child)?,
            _ => logging::register(&child)?,
        }
        modules.set_item(&full, &child)?;
        m.add(name, &child)?;
    }
    m.add(
        "set_scan_phase",
        part(py, "_common")?.getattr("set_scan_phase")?,
    )?;
    for name in ["posthog", "scarf"] {
        m.add(name, part(py, "events")?.getattr(name)?)?;
    }
    m.add_function(wrap_pyfunction!(report_error, m)?)?;
    m.add(
        "__all__",
        ["posthog", "report_error", "scarf", "set_scan_phase"],
    )
}
