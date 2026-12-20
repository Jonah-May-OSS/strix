//! Configuration for registered backend names. The public dictionaries stay
//! on the Python module to support downstream plugins and module reloads.
use super::*;
type Module<'p> = Bound<'p, PyModule>;

fn registry(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.runtime.backends")
}

#[pyfunction]
fn supported_backends(py: Python<'_>) -> PyResult<Bound<'_, PyList>> {
    py.import("builtins")?
        .call_method1("sorted", (registry(py)?.getattr("_BACKENDS")?,))?
        .cast_into()
        .map_err(Into::into)
}

#[pyfunction]
fn get_backend<'p>(name: &Bound<'p, PyString>) -> PyResult<Obj<'p>> {
    let py = name.py();
    let m = registry(py)?;
    let backend = m.getattr("_BACKENDS")?.call_method1("get", (name,))?;
    if backend.is_none() {
        let choices = PyString::new(py, ", ").call_method1("join", (supported_backends(py)?,))?;
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "Unknown STRIX_RUNTIME_BACKEND: {} (supported: {choices})",
            name.repr()?
        )));
    }
    m.getattr("logger")?
        .call_method1("debug", ("Selected sandbox backend: %s", name))?;
    Ok(backend)
}

/// Replacing an entry resets its local filesystem permission unless the
/// replacement explicitly opts in.
#[pyfunction(signature=(name,backend,*,supports_bind_mounts=false))]
fn register_backend(name: &str, backend: &Obj<'_>, supports_bind_mounts: bool) -> PyResult<()> {
    let m = registry(backend.py())?;
    m.getattr("_BACKENDS")?.set_item(name, backend)?;
    let operation = if supports_bind_mounts {
        "add"
    } else {
        "discard"
    };
    m.getattr("_BIND_MOUNT_BACKENDS")?
        .call_method1(operation, (name,))?;
    m.getattr("logger")?.call_method1(
        "info",
        (
            "Registered sandbox backend: %s (bind mounts: %s)",
            name,
            supports_bind_mounts,
        ),
    )?;
    Ok(())
}

#[pyfunction]
fn backend_supports_bind_mounts(py: Python<'_>, name: &str) -> PyResult<bool> {
    registry(py)?
        .getattr("_BIND_MOUNT_BACKENDS")?
        .contains(name)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(get_backend, m)?)?;
    m.add_function(wrap_pyfunction!(register_backend, m)?)?;
    m.add_function(wrap_pyfunction!(backend_supports_bind_mounts, m)?)?;
    m.add_function(wrap_pyfunction!(supported_backends, m)?)
}
