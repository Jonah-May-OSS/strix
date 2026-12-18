//! Cached release notifications only. No network access or installation.
use super::*;
use pyo3::types::PyString;

const DISABLE_KEYS: [&str; 7] = [
    "STRIX_NO_UPDATE_CHECK",
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "JENKINS_URL",
    "BUILDKITE",
    "CIRCLECI",
];

fn disabled(env: &Bound<'_, PyAny>) -> PyResult<bool> {
    for key in DISABLE_KEYS {
        if env.call_method1("get", (key,))?.is_truthy()? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn notifications_disabled(py: Python<'_>) -> PyResult<bool> {
    disabled(&py.import("os")?.getattr("environ")?)
}

fn cached<'a>(operation: &str, fields: &Bound<'a, PyDict>) -> PyResult<Bound<'a, PyAny>> {
    let py = fields.py();
    if notifications_disabled(py)? {
        return Ok(PyDict::new(py).into_any());
    }
    let host = py.import("strix.interface.update_check")?;
    let thread = host.getattr("_background_thread")?;
    if !thread.is_none() {
        thread.call_method1("join", (0.2,))?;
    }
    fields.set_item("current", host.call_method0("get_version")?)?;
    host.call_method("_cache", (operation,), Some(fields))
}

#[pyfunction(signature=(*,respect_skip=true))]
fn get_available_update(py: Python<'_>, respect_skip: bool) -> PyResult<Option<String>> {
    let fields = PyDict::new(py);
    fields.set_item("respect_skip", respect_skip)?;
    let value = cached("status", &fields)?.call_method1("get", ("available",))?;
    if value.is_instance_of::<PyString>() {
        return value.extract();
    }
    Ok(None)
}

#[pyfunction(signature=(console,*,interactive))]
fn show_notice<'a>(console: &Bound<'a, PyAny>, interactive: bool) -> PyResult<Bound<'a, PyAny>> {
    let py = console.py();
    let fields = PyDict::new(py);
    fields.set_item(
        "binary",
        py.import("strix.interface.update_check")?
            .call_method0("is_binary_install")?,
    )?;
    fields.set_item("prefix", py.import("sys")?.getattr("prefix")?)?;
    fields.set_item("interactive", interactive)?;
    let plan = cached("notice", &fields)?;
    for line in plan
        .call_method1("get", ("lines", PyList::empty(py)))?
        .try_iter()?
    {
        console.call_method1("print", (line?,))?;
    }
    Ok(plan)
}

#[pyfunction]
fn notify_update(console: &Bound<'_, PyAny>) -> PyResult<()> {
    show_notice(console, false)?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(notifications_disabled, m)?)?;
    m.add_function(wrap_pyfunction!(get_available_update, m)?)?;
    m.add_function(wrap_pyfunction!(show_notice, m)?)?;
    m.add_function(wrap_pyfunction!(notify_update, m)?)
}

#[test]
fn opt_out_and_ci_suppress_notifications() -> PyResult<()> {
    Python::attach(|py| {
        let env = PyDict::new(py);
        for key in DISABLE_KEYS {
            env.set_item(key, "")?;
            assert!(!disabled(&env)?);
            env.set_item(key, "1")?;
            assert!(disabled(&env)?);
            env.clear();
        }
        Ok(())
    })
}
