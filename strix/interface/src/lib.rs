//! Lightweight bindings for offline commands. Keep the interactive CLI lazy.
use pyo3::{
    exceptions::{PyKeyboardInterrupt, PyOSError, PyValueError},
    prelude::*,
    types::{PyDict, PyList},
};

#[path = "../../await_sdk.rs"]
mod await_sdk;
mod interactive;
#[path = "../../../reporting/src/local/links.rs"]
mod links;
mod notices;
#[macro_use]
#[path = "../shared/api.rs"]
mod api;
mod callbacks;
mod cloud_display;
mod cloud_errors;
mod cloud_output;
mod cloud_policy;
mod cloud_status;
mod consent;
mod diff_records;
mod diff_scope;
mod display;
mod document_files;
mod environment;
mod file_identity;
mod git_metadata;
mod model_check;
mod options;
mod panels;
mod records;
#[path = "../shared/schema.rs"]
mod schema;
mod source_privacy;
mod startup;
mod upload_cleanup;
mod workspace;

#[pyfunction(signature=(value, *, trusted_origin=None, require_trusted_origin=false))]
fn is_safe_web_url(
    value: &Bound<'_, PyAny>,
    trusted_origin: Option<&str>,
    require_trusted_origin: bool,
) -> bool {
    value
        .extract::<String>()
        .is_ok_and(|url| links::allowed(&url, trusted_origin, require_trusted_origin))
}

fn configure(stream: &Bound<'_, PyAny>) -> PyResult<()> {
    if !stream.hasattr("reconfigure")? {
        return Ok(());
    }
    let method = stream.getattr("reconfigure")?;
    if method.is_none() {
        return Ok(());
    }
    let py = stream.py();
    let args = PyDict::new(py);
    args.set_item("encoding", "utf-8")?;
    match method.call((), Some(&args)) {
        Err(e) if !e.is_instance_of::<PyValueError>(py) && !e.is_instance_of::<PyOSError>(py) => {
            Err(e)
        }
        _ => Ok(()),
    }
}

#[pyfunction]
fn force_utf8_streams(py: Python<'_>) -> PyResult<()> {
    let sys = py.import("sys")?;
    for name in ["stdout", "stderr"] {
        configure(&sys.getattr(name)?)?
    }
    Ok(())
}

fn run(py: Python<'_>, command: &str, argv: &Bound<'_, PyList>, input: bool) -> PyResult<i32> {
    let native = py.import("strix.interface.viewer.native")?;
    let binary = native.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        py.import("sys")?.getattr("stderr")?.call_method1(
            "write",
            ("Install strix-report or set STRIX_REPORT_BIN to its absolute path.\n",),
        )?;
        return Ok(1);
    }
    let args = PyList::empty(py);
    args.append(binary.str()?)?;
    args.append(command)?;
    let options = PyDict::new(py);
    options.set_item("check", false)?;
    if input {
        // Completion fragments may contain credentials. Never put them in argv.
        options.set_item(
            "input",
            py.import("json")?
                .call_method1("dumps", (argv,))?
                .call_method0("encode")?,
        )?;
    } else {
        args.call_method1("extend", (argv,))?;
        options.set_item("input", py.None())?;
    }
    match py
        .import("subprocess")?
        .call_method("run", (args,), Some(&options))
    {
        Ok(result) => result.getattr("returncode")?.extract(),
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => Ok(130),
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            py.import("sys")?.getattr("stderr")?.call_method1(
                "write",
                ("Unable to launch strix-report. Check the installed binary.\n",),
            )?;
            Ok(1)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn run_report(py: Python<'_>, argv: &Bound<'_, PyList>) -> PyResult<i32> {
    run(py, "public-report", argv, false)
}
#[pyfunction]
fn run_completions(py: Python<'_>, argv: &Bound<'_, PyList>) -> PyResult<i32> {
    run(py, "shell-completions", argv, true)
}
#[pyfunction]
fn run_view(py: Python<'_>, argv: &Bound<'_, PyList>) -> PyResult<i32> {
    py.import("strix.interface.viewer.session")?
        .call_method1("start", (argv,))?
        .extract()
}

#[pyfunction]
fn run_offline(py: Python<'_>, argv: &Bound<'_, PyList>) -> PyResult<Option<i32>> {
    if argv.len() < 2 {
        return Ok(None);
    }
    let command = argv.get_item(1)?;
    let args = argv.get_slice(2, argv.len());
    let code = if command.eq("view")? {
        if py.import("sys")?.getattr("platform")?.eq("win32")? {
            force_utf8_streams(py)?;
        }
        run_view(py, &args)?
    } else if command.eq("completion")? || command.eq("completions")? {
        run_completions(py, &args)?
    } else if command.eq("report")? {
        run_report(py, &args)?
    } else if command.eq("ticket")? {
        run_report(py, &argv.get_slice(1, argv.len()))?
    } else {
        return Ok(None);
    };
    Ok(Some(code))
}

#[pyfunction]
fn main(py: Python<'_>) -> PyResult<()> {
    let sys = py.import("sys")?;
    let argv = sys.getattr("argv")?;
    if let Some(code) = run_offline(py, argv.cast()?)? {
        return Err(pyo3::exceptions::PySystemExit::new_err(code));
    }
    py.import("strix.interface.main")?.call_method0("main")?;
    Ok(())
}

#[pymodule(gil_used = true)]
fn interface(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    interactive::register(m)?;
    notices::register(m)?;
    display::register(m)?;
    environment::register(m)?;
    git_metadata::register(m)?;
    cloud_policy::register(m)?;
    m.add_function(wrap_pyfunction!(run_offline, m)?)?;
    m.add_function(wrap_pyfunction!(main, m)?)?;
    m.add("_dispatch_cli", m.getattr("main")?)?;
    m.add("__all__", ["main"])?;
    m.add_function(wrap_pyfunction!(run_view, m)?)?;
    m.add_function(wrap_pyfunction!(force_utf8_streams, m)?)?;
    m.add_function(wrap_pyfunction!(run_report, m)?)?;
    m.add_function(wrap_pyfunction!(run_completions, m)?)?;
    let links = PyModule::new(py, "strix.interface.url_safety")?;
    links.add_function(wrap_pyfunction!(is_safe_web_url, &links)?)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("strix.interface.url_safety", &links)?;
    m.add("url_safety", links)
}

#[cfg(test)]
mod tests;
