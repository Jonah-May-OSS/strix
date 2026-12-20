//! Runtime diagnostics and resource cleanup.
#[path = "../../../await_sdk.rs"]
mod await_sdk;
mod cleanup;
mod deferred;
mod outcome;
mod registry;
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};

#[pymodule(gil_used = true)]
fn status(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    registry::register(m)?;
    m.add_class::<outcome::RunRecords>()?;
    m.add_function(wrap_pyfunction!(outcome::review_guard, m)?)?;
    m.add_function(wrap_pyfunction!(outcome::record_exit, m)?)?;
    m.add_function(wrap_pyfunction!(outcome::log_missing_report, m)?)?;
    m.add_function(wrap_pyfunction!(outcome::reconcile_budget, m)?)?;
    m.add_class::<deferred::DeferredResources>()?;
    m.add_class::<deferred::DeferredSandboxClient>()?;
    m.add_function(wrap_pyfunction!(cleanup::close_run_resources, m)?)?;
    m.add_function(wrap_pyfunction!(cleanup::schedule_discard, m)?)?;
    m.add_function(wrap_pyfunction!(cleanup::stop_container, m)?)?;
    m.add_function(wrap_pyfunction!(cleanup::cleanup, m)?)?;
    m.add_function(wrap_pyfunction!(cleanup::discard_session, m)?)?;
    m.add_function(wrap_pyfunction!(cleanup::discard_when_created, m)?)?;
    m.add_function(wrap_pyfunction!(root_cause, m)?)?;
    m.add_function(wrap_pyfunction!(error_detail, m)?)?;
    let args = PyList::new(py, [py.get_type::<PyString>()])?;
    let callable = py.import("collections.abc")?.getattr("Callable")?;
    m.add("StatusSink", callable.get_item((args, py.None()))?)
}

type Obj<'p> = Bound<'p, PyAny>;

/// Follow SDK exception wrappers without looping on cyclic cause/context chains.
#[pyfunction]
fn root_cause<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let mut seen = std::collections::HashSet::new();
    let mut current = exc.clone();
    while seen.insert(current.as_ptr()) {
        let cause = current.getattr("__cause__")?;
        if cause.is_truthy()? {
            current = cause;
            continue;
        }
        let context = current.getattr("__context__")?;
        if context.is_truthy()? {
            current = context;
            continue;
        }
        let mut nested = None;
        for item in current.getattr("args")?.try_iter()? {
            let item = item?;
            if item.is_instance_of::<pyo3::exceptions::PyBaseException>() {
                nested = Some(item);
            }
        }
        let Some(next) = nested else {
            break;
        };
        current = next;
    }
    Ok(current)
}

#[pyfunction]
fn error_detail<'p>(cause: &Obj<'p>) -> PyResult<Obj<'p>> {
    let name = cause.get_type().getattr("__name__")?;
    let text = cause.str()?.call_method0("strip")?;
    if !text.is_truthy()? {
        return Ok(name);
    }
    if text.contains(&name)? {
        return Ok(text);
    }
    PyString::new(cause.py(), "{}: {}").call_method1("format", (name, text))
}

#[test]
fn nested_errors_and_cycles_preserve_identity() -> PyResult<()> {
    Python::attach(|py| {
        let kind = py.get_type::<pyo3::exceptions::PyRuntimeError>();
        let inner = kind.call1(("disk full",))?;
        let outer = kind.call1(("wrapped", &inner))?;
        assert!(root_cause(&outer)?.is(&inner));
        assert!(error_detail(&inner)?.eq("RuntimeError: disk full")?);
        inner.setattr("__cause__", &outer)?;
        assert!(root_cause(&outer)?.is(&outer));
        inner.setattr("__cause__", py.None())?;
        Ok(())
    })
}
