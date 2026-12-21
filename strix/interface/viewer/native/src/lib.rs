#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

mod pipe;
mod relay;
use pipe::{Deadline, ReportPipe};

fn path(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("pathlib")?.getattr("Path")
}

#[pyfunction(pass_module)]
fn executable<'p>(m: &Module<'p>, name: &str, setting: &str) -> PyResult<Option<Obj<'p>>> {
    let py = m.py();
    let configured = env(py, setting)?;
    let path = path(py)?;
    let binary = if configured.is_truthy()? {
        path.call1((configured,))?
    } else {
        let filename = if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_owned()
        };
        let source = path
            .call1((m.getattr("__file__")?,))?
            .call_method0("resolve")?;
        // Also support frozen loaders exposing the module as viewer/native.*.
        let depth = if text(&source.getattr("name")?)?.starts_with("__init__.") {
            3
        } else {
            2
        };
        let packaged = source
            .getattr("parents")?
            .get_item(depth)?
            .call_method1("joinpath", ("bin", &filename))?;
        if packaged.call_method0("is_file")?.is_truthy()? {
            packaged
        } else {
            path.call1((py.import("sys")?.getattr("executable")?,))?
                .call_method1("with_name", (filename,))?
        }
    };
    Ok((binary.call_method0("is_absolute")?.is_truthy()?
        && binary.call_method0("is_file")?.is_truthy()?)
    .then_some(binary))
}

fn reporter<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        Err(PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ))
    } else {
        Ok(binary)
    }
}

#[pyfunction]
fn _environment(py: Python<'_>) -> PyResult<Map<'_>> {
    let values = PyDict::new(py);
    for key in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
        let value = env(py, key)?;
        if !value.is_none() {
            values.set_item(key, value)?;
        }
    }
    Ok(values)
}

fn transport_error(py: Python<'_>, e: &PyErr) -> PyResult<bool> {
    Ok(e.is_instance_of::<PyOSError>(py)
        || e.is_instance_of::<PyValueError>(py)
        || e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?))
}

#[pyfunction(signature=(command,data=None,*,timeout=None))]
fn run_native<'p>(
    command: &Obj<'p>,
    data: Option<&Obj<'p>>,
    timeout: Option<f64>,
) -> PyResult<Obj<'p>> {
    let py = command.py();
    let sp = py.import("subprocess")?;
    let null = sp.getattr("DEVNULL")?;
    let seconds = timeout.unwrap_or(if data.is_none() { 30.0 } else { 120.0 });
    let args = kw!(py,"input"=>data,"stdin"=>data.is_none().then_some(&null),"stdout"=>sp.getattr("PIPE")?,"stderr"=>&null,"env"=>_environment(py)?,"timeout"=>seconds,"check"=>true);
    sp.call_method("run", (command,), Some(&args))?
        .getattr("stdout")
}

#[pyfunction(pass_module)]
fn terminal_history<'p>(m: &Module<'p>, root: &Obj<'p>, limit: i64) -> PyResult<Obj<'p>> {
    let py = m.py();
    let binary = reporter(m)?;
    let result = (|| {
        let args = [
            text(&binary)?,
            "tui-history".into(),
            text(&root.call_method0("absolute")?)?,
            limit.to_string(),
        ];
        let raw = m.call_method1("run_native", (args,))?;
        let entries = py.import("json")?.call_method1("loads", (raw,))?;
        if entries.len()? != 4 {
            return Err(PyValueError::new_err("Invalid history"));
        }
        py.import("builtins")?.call_method1("tuple", (entries,))
    })();
    match result {
        Err(e) if transport_error(py, &e)? => Ok((PyList::empty(py), PyList::empty(py), 0, false)
            .into_pyobject(py)?
            .into_any()),
        other => other,
    }
}

#[pyfunction(pass_module)]
fn terminal_stats<'p>(m: &Module<'p>, binary: &str, payload: &Obj<'p>) -> PyResult<Obj<'p>> {
    m.getattr("_stats_pipe")?
        .call_method1("exchange", (path(m.py())?.call1((binary,))?, payload))
}

#[pymodule(gil_used = true)]
fn native(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let viewer = py.import("strix.interface.viewer")?;
    for key in ["ReportReader", "saved_data", "_asset_frame"] {
        m.add(key, viewer.getattr(key)?)?;
    }
    m.add_class::<Deadline>()?;
    m.add_class::<ReportPipe>()?;
    for (key, cmd) in [
        ("_stats_pipe", "terminal-stats"),
        ("_auth_pipe", "viewer-auth"),
    ] {
        let pipe = m.call_method1("_ReportPipe", (cmd,))?;
        py.import("atexit")?
            .call_method1("register", (pipe.getattr("close")?,))?;
        m.add(key, pipe)?;
    }
    relay::register(m)?;
    export!(
        m,
        executable,
        _environment,
        run_native,
        terminal_history,
        terminal_stats
    )
}

#[cfg(test)]
mod integration;
