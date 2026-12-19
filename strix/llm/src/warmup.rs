//! Background imports only. Keep the main thread out of the same import
//! graph until the worker exits, or CPython can encounter a lock cycle.
use pyo3::{
    exceptions::PyException,
    prelude::*,
    types::{PyDict, PyTuple},
};

type Module<'p> = Bound<'p, PyModule>;

#[pyfunction(pass_module)]
fn _warm(m: &Module<'_>, modules: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = m.py();
    let importer = py.import("importlib")?.getattr("import_module")?;
    for name in modules.try_iter()? {
        let name = name?;
        if let Err(err) = importer.call1((&name,)) {
            if !err.is_instance_of::<PyException>(py) {
                return Err(err);
            }
            let kwargs = PyDict::new(py);
            kwargs.set_item("exc_info", err.value(py))?;
            m.getattr("logger")?.call_method(
                "debug",
                ("Import warm-up for %r failed", name),
                Some(&kwargs),
            )?;
        }
    }
    Ok(())
}

// Thread.start releases the GIL. Serialize publication so a concurrent
// waiter never joins a thread that has yet to start.
fn worker<'p>(m: &Module<'p>, start: Option<Bound<'p, PyAny>>) -> PyResult<Bound<'p, PyAny>> {
    let lock = m.getattr("_lock")?;
    lock.call_method0("acquire")?;
    let result = (|| {
        let current = m.getattr("_thread")?;
        let Some(modules) = start else {
            return Ok(current);
        };
        if !current.is_none() {
            return Ok(current);
        }
        let py = m.py();
        let kwargs = PyDict::new(py);
        kwargs.set_item("target", m.getattr("_warm")?)?;
        kwargs.set_item("args", (modules,))?;
        kwargs.set_item("name", "strix-import-warmup")?;
        kwargs.set_item("daemon", true)?;
        let thread = py
            .import("threading")?
            .call_method("Thread", (), Some(&kwargs))?;
        thread.call_method0("start")?;
        m.setattr("_thread", &thread)?;
        Ok(thread)
    })();
    lock.call_method0("release")?;
    result
}

#[pyfunction(pass_module, signature=(modules=None))]
fn start_import_warmup<'p>(
    m: &Module<'p>,
    modules: Option<Bound<'p, PyAny>>,
) -> PyResult<Bound<'p, PyAny>> {
    let names = match modules {
        Some(names) => names,
        None => m.getattr("WARMUP_MODULES")?,
    };
    worker(m, Some(names))
}

#[pyfunction(pass_module)]
fn wait_for_import_warmup(m: &Module<'_>) -> PyResult<()> {
    let thread = worker(m, None)?;
    if !thread.is_none() {
        thread.call_method0("join")?;
    }
    Ok(())
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "WARMUP_MODULES",
        PyTuple::new(py, ["strix.core.runner", "litellm", "caido_sdk_client"])?,
    )?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("_thread", py.None())?;
    m.add("_lock", py.import("threading")?.call_method0("Lock")?)?;
    m.add_function(wrap_pyfunction!(_warm, m)?)?;
    m.add_function(wrap_pyfunction!(start_import_warmup, m)?)?;
    m.add_function(wrap_pyfunction!(wait_for_import_warmup, m)?)
}
