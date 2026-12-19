//! Host the saved-run viewer. Only the local worker reads the report.
use pyo3::{
    exceptions::{
        PyAttributeError, PyException, PyKeyError, PyKeyboardInterrupt, PyOSError, PyValueError,
    },
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};
type Obj<'p> = Bound<'p, PyAny>;

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    if name == "serve" {
        return py.import("strix.interface.viewer.server")?.getattr("serve");
    }
    Err(PyAttributeError::new_err(name.to_owned()))
}

fn send(input: &Obj<'_>, value: &Obj<'_>) -> PyResult<()> {
    let py = input.py();
    let mut s = py
        .import("json")?
        .call_method1("dumps", (value,))?
        .extract::<String>()?;
    s.push('\n');
    input.call_method1("write", (PyBytes::new(py, s.as_bytes()),))?;
    input.call_method0("flush")?;
    Ok(())
}

fn config<'p>(py: Python<'p>, argv: &Bound<'p, PyList>) -> PyResult<Bound<'p, PyDict>> {
    let os = py.import("os")?;
    let settings = PyDict::new(py);
    settings.set_item("args", argv)?;
    let home = py
        .import("pathlib")?
        .getattr("Path")?
        .call_method0("home")?;
    settings.set_item(
        "private_dir",
        home.call_method1("joinpath", (".strix",))?.str()?,
    )?;
    let flag = os
        .call_method1("getenv", ("STRIX_TELEMETRY", ""))?
        .extract::<String>()?;
    let analytics = match flag.trim().to_ascii_lowercase().as_str() {
        "0" | "false" | "no" | "off" => py.None().into_bound(py),
        _ => py
            .import("strix.telemetry.events")?
            .call_method0("analytics_context")?,
    };
    settings.set_item("analytics", analytics)?;
    settings.set_item(
        "pqc",
        os.call_method1("getenv", ("STRIX_REQUIRE_PQC", "0"))?,
    )?;
    let transcript = os.call_method1("getenv", ("STRIX_TRANSCRIPT_BIN",))?;
    settings.set_item("transcript", transcript.is_truthy()?.then_some(transcript))?;
    Ok(settings)
}

#[pyfunction]
fn _host(py: Python<'_>, child: &Obj<'_>, argv: &Bound<'_, PyList>) -> PyResult<i32> {
    let input = child.getattr("stdin")?;
    let output = child.getattr("stdout")?;
    send(&input, config(py, argv)?.as_any())?;
    let loads = py.import("json")?.getattr("loads")?;
    let plan = loads.call1((output.call_method0("readline")?,))?;
    let sys = py.import("sys")?;
    let message = plan.get_item("message")?;
    if plan.contains("exit")? {
        let code = py
            .import("builtins")?
            .getattr("int")?
            .call1((plan.get_item("exit")?,))?
            .extract::<i32>()?;
        sys.getattr(if code == 0 { "stdout" } else { "stderr" })?
            .call_method1("write", (format!("{message}\n"),))?;
        return Ok(code);
    }
    let stdout = sys.getattr("stdout")?;
    stdout.call_method1("write", (message,))?;
    stdout.call_method0("flush")?;
    if plan.get_item("open_browser")?.is_truthy()? {
        let url = plan.get_item("url")?;
        if let Err(e) = py.import("webbrowser")?.call_method1("open", (url,)) {
            if !e.is_instance_of::<PyException>(py) {
                return Err(e);
            }
        }
    }
    for line in output.try_iter()? {
        let msg = loads.call1((line?,))?;
        if msg.call_method1("get", ("request",))?.eq("settings")? {
            let url = match py
                .import("strix.interface.viewer.native")?
                .call_method0("relay_url")
            {
                Ok(url) => url,
                Err(e) if e.is_instance_of::<PyException>(py) => {
                    pyo3::types::PyString::new(py, "").into_any()
                }
                Err(e) => return Err(e),
            };
            send(&input, &url)?;
        }
    }
    child.call_method0("wait")?.extract()
}

fn cleanup(child: &Obj<'_>, sub: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = child.py();
    let input = child.getattr("stdin")?;
    if !input.is_none() {
        if let Err(e) = input.call_method0("close") {
            if !e.is_instance_of::<PyOSError>(py) {
                return Err(e);
            }
        }
    }
    let opts = PyDict::new(py);
    opts.set_item("timeout", 3)?;
    if let Err(e) = child.call_method("wait", (), Some(&opts)) {
        if !e.is_instance(py, &sub.getattr("TimeoutExpired")?) {
            return Err(e);
        }
        child.call_method0("kill")?;
    }
    Ok(())
}

#[pyfunction]
fn start(py: Python<'_>, argv: &Bound<'_, PyList>) -> PyResult<i32> {
    let native = py.import("strix.interface.viewer.native")?;
    let binary = native.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    let sys = py.import("sys")?;
    let stderr = sys.getattr("stderr")?;
    if binary.is_none() {
        stderr.call_method1(
            "write",
            ("Install strix-report or set STRIX_REPORT_BIN to its absolute path.\n",),
        )?;
        return Ok(1);
    }
    let sub = py.import("subprocess")?;
    let launch = || -> PyResult<i32> {
        let opts = PyDict::new(py);
        opts.set_item("stdin", sub.getattr("PIPE")?)?;
        opts.set_item("stdout", sub.getattr("PIPE")?)?;
        opts.set_item("env", native.call_method0("_environment")?)?;
        let args = PyList::new(
            py,
            [binary.str()?.extract::<String>()?, "viewer-serve".into()],
        )?;
        let process = sub.call_method("Popen", (args,), Some(&opts))?;
        let child = process.call_method0("__enter__")?;
        let result = _host(py, &child, argv);
        let closed = cleanup(&child, &sub);
        process.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        closed?;
        result
    };
    match launch() {
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => {
            sys.getattr("stdout")?
                .call_method1("write", ("\nViewer stopped.\n",))?;
            Ok(0)
        }
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance_of::<PyValueError>(py)
                || e.is_instance_of::<PyKeyError>(py)
                || e.is_instance(py, &sub.getattr("SubprocessError")?) =>
        {
            stderr.call_method1(
                "write",
                ("Cannot start viewer. Check run.json and the strix-report installation.\n",),
            )?;
            Ok(1)
        }
        result => result,
    }
}

mod http;
mod reader;

#[pymodule(gil_used = true)]
fn viewer(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    reader::register(m)?;
    m.add_class::<http::ReportHandler>()?;
    m.add("__all__", ["serve"])?;
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    let session = PyModule::new(py, "strix.interface.viewer.session")?;
    session.add_function(wrap_pyfunction!(_host, &session)?)?;
    session.add_function(wrap_pyfunction!(start, &session)?)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("strix.interface.viewer.session", &session)?;
    m.add("session", session)
}
#[cfg(test)]
mod tests;
