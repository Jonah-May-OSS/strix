use super::*;
use pyo3::sync::MutexExt;
use std::sync::Mutex;

static FIRST_RUN: Mutex<()> = Mutex::new(());

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let id: String = py
        .import("uuid")?
        .call_method0("uuid4")?
        .getattr("hex")?
        .extract()?;
    m.add("SESSION_ID", &id[..16])?;
    m.add("_FIRST_RUN_CACHED", py.None())?;
    m.add("_scan_phase", "startup")?;
    m.add_function(wrap_pyfunction!(get_version, m)?)?;
    m.add_function(wrap_pyfunction!(is_first_run, m)?)?;
    m.add_function(wrap_pyfunction!(base_props, m)?)?;
    m.add_function(wrap_pyfunction!(get_scan_phase, m)?)?;
    m.add_function(wrap_pyfunction!(set_scan_phase, m)?)?;
    m.add_function(wrap_pyfunction!(exception_props, m)?)
}

#[pyfunction]
fn get_version(py: Python<'_>) -> PyResult<String> {
    let metadata = py.import("importlib.metadata")?;
    match metadata.call_method1("version", ("strix-agent",)) {
        Ok(v) => v.extract(),
        Err(e) if e.matches(py, metadata.getattr("PackageNotFoundError")?)? => Ok("unknown".into()),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn is_first_run(py: Python<'_>) -> PyResult<bool> {
    let common = part(py, "_common")?;
    let policy = py.import("strix.utils.local_policy")?;
    let _lock = FIRST_RUN
        .lock_py_attached(py)
        .unwrap_or_else(|e| e.into_inner());
    if let Some(value) = common
        .getattr("_FIRST_RUN_CACHED")?
        .extract::<Option<bool>>()?
    {
        return Ok(value);
    }
    let home = py
        .import("pathlib")?
        .getattr("Path")?
        .call_method0("home")?;
    let dir = home.call_method1("joinpath", (".strix",))?.str()?;
    let first = policy
        .call_method(
            "local_policy",
            ("first_run",),
            Some(&fields!(py, "directory" => dir)),
        )?
        .extract::<bool>()
        .unwrap_or(false);
    common.setattr("_FIRST_RUN_CACHED", first)?;
    Ok(first)
}

#[pyfunction]
fn base_props(py: Python<'_>) -> PyResult<Dict<'_>> {
    let platform = py.import("platform")?;
    let info = py.import("sys")?.getattr("version_info")?;
    Ok(fields!(py,
        "os" => platform.call_method0("system")?.call_method0("lower")?,
        "arch" => platform.call_method0("machine")?,
        "python" => format!("{}.{}", info.getattr("major")?,info.getattr("minor")?),
        "strix_version" => get_version(py)?,
    ))
}

#[pyfunction]
fn set_scan_phase(py: Python<'_>, phase: &str) -> PyResult<()> {
    part(py, "_common")?.setattr("_scan_phase", phase)
}

#[pyfunction]
fn get_scan_phase(py: Python<'_>) -> PyResult<Obj<'_>> {
    part(py, "_common")?.getattr("_scan_phase")
}

// Deliberately never format an exception, its arguments or its traceback.
fn class<'p>(exc: &Obj<'p>) -> PyResult<(Obj<'p>, Obj<'p>)> {
    let ty = exc.get_type();
    Ok((ty.getattr("__module__")?, ty.getattr("__name__")?))
}

#[pyfunction]
fn exception_props<'p>(exc: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = exc.py();
    let exc = if exc.is_instance_of::<pyo3::exceptions::PyBaseExceptionGroup>() {
        exc.getattr("exceptions")?.get_item(0)?
    } else {
        exc.clone()
    };
    let result = fields!(py, "exception_type" => class(&exc)?);
    let mut cause = exc.getattr("__cause__")?;
    if cause.is_none() && !exc.getattr("__suppress_context__")?.is_truthy()? {
        cause = exc.getattr("__context__")?;
    }
    if !cause.is_none() {
        result.set_item("exception_cause", class(&cause)?)?;
    }
    Ok(result)
}
