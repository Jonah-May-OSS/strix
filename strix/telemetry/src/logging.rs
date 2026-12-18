//! Keep the host's logging registry and asyncio context propagation. The
//! filters and teardown are native callables owned by that registry.
use super::*;

const ROOTS: [&str; 2] = ["strix", "openai.agents"];
const STREAM: &str = "_strix_stream_handler";
const SCAN: &str = "_strix_scan_handler";
const SDK: &str = "agents.sandbox.sandboxes.docker";
const FORMAT: &str =
    "%(asctime)s.%(msecs)03d %(levelname)-7s %(scan_id)s %(agent_id)s %(name)s: %(message)s";

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("_TRACKED_ROOTS", ROOTS)?;
    m.add("_STREAM_TAG", STREAM)?;
    m.add("_HANDLER_TAG", SCAN)?;
    for (key, name) in [
        ("_SCAN_ID", "strix_scan_id"),
        ("_AGENT_ID", "strix_agent_id"),
    ] {
        m.add(
            key,
            py.import("contextvars")?.call_method(
                "ContextVar",
                (name,),
                Some(&fields!(py, "default" => py.None())),
            )?,
        )?;
    }
    let install = wrap_pyfunction!(_silence_pty_threshold_warning, m)?;
    m.add(
        "_silence_pty_threshold_warning",
        py.import("functools")?.call_method1("cache", (install,))?,
    )?;
    m.add_function(wrap_pyfunction!(set_scan_id, m)?)?;
    m.add_function(wrap_pyfunction!(set_agent_id, m)?)?;
    m.add_function(wrap_pyfunction!(configure_dependency_logging, m)?)?;
    m.add_function(wrap_pyfunction!(setup_console_logging, m)?)?;
    m.add_function(wrap_pyfunction!(setup_scan_logging, m)?)?;
    m.add_function(wrap_pyfunction!(unraisable, m)?)?;
    Ok(())
}

#[pyfunction]
fn set_scan_id(py: Python<'_>, scan_id: &str) -> PyResult<()> {
    part(py, "logging")?
        .getattr("_SCAN_ID")?
        .call_method1("set", (scan_id,))?;
    Ok(())
}
#[pyfunction]
fn set_agent_id(py: Python<'_>, agent_id: Option<&str>) -> PyResult<()> {
    part(py, "logging")?
        .getattr("_AGENT_ID")?
        .call_method1("set", (agent_id,))?;
    Ok(())
}

fn logger<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    py.import("logging")?.call_method1("getLogger", (name,))
}

#[pyfunction]
fn annotate(record: &Obj<'_>) -> PyResult<bool> {
    let m = part(record.py(), "logging")?;
    for (field, key) in [("scan_id", "_SCAN_ID"), ("agent_id", "_AGENT_ID")] {
        let value = m.getattr(key)?.call_method0("get")?;
        if value.is_truthy()? {
            record.setattr(field, value)?;
        } else {
            record.setattr(field, "-")?;
        }
    }
    Ok(true)
}
#[pyfunction]
fn quiet_sdk(record: &Obj<'_>) -> PyResult<bool> {
    let name = record.getattr("name")?.extract::<String>()?;
    Ok(record.getattr("levelno")?.ge(30)?
        || !(name == "openai.agents" || name.starts_with("openai.agents.")))
}
#[pyfunction]
fn hide_threshold(record: &Obj<'_>) -> PyResult<bool> {
    Ok(!record
        .call_method0("getMessage")?
        .contains("PTY process count reached warning threshold")?)
}
#[pyfunction]
fn _silence_pty_threshold_warning(py: Python<'_>) -> PyResult<()> {
    logger(py, SDK)?.call_method1("addFilter", (wrap_pyfunction!(hide_threshold, py)?,))?;
    Ok(())
}

fn warn(u: &Obj<'_>) -> PyResult<()> {
    let py = u.py();
    let target = logger(py, "strix.telemetry")?;
    if !target.call_method0("hasHandlers")?.is_truthy()? {
        return Ok(());
    }
    let message = u.getattr("err_msg")?;
    let message = if message.is_truthy()? {
        message.extract::<String>()?
    } else {
        format!("Exception ignored in {}", u.getattr("object")?.repr()?)
    };
    let info = (
        u.getattr("exc_type")?,
        u.getattr("exc_value")?,
        u.getattr("exc_traceback")?,
    );
    target.call_method(
        "warning",
        (message,),
        Some(&fields!(py, "exc_info" => info)),
    )?;
    Ok(())
}
#[pyfunction]
fn unraisable(u: &Obj<'_>) {
    // The logging registry may already have been destroyed at interpreter exit.
    let _ = warn(u);
}
#[pyfunction]
fn configure_dependency_logging(py: Python<'_>) -> PyResult<()> {
    let sys = py.import("sys")?;
    if let Ok(sdk) = sys.getattr("modules")?.get_item("litellm") {
        let _ = sdk
            .getattr("_logging")
            .and_then(|l| l.call_method0("_disable_debugging"));
    }
    let aio = logger(py, "asyncio")?;
    aio.call_method1("setLevel", (50,))?;
    aio.setattr("propagate", false)?;
    let opts = fields!(py, "category" => py.get_type::<pyo3::exceptions::PyRuntimeWarning>(), "module" => "asyncio");
    py.import("warnings")?
        .call_method("filterwarnings", ("ignore",), Some(&opts))?;
    let m = part(py, "logging")?;
    sys.setattr("unraisablehook", m.getattr("unraisable")?)?;
    m.call_method0("_silence_pty_threshold_warning")?;
    Ok(())
}

#[pyclass]
struct CurrentStderr;
#[pymethods]
impl CurrentStderr {
    fn write(&self, py: Python<'_>, text: &str) -> PyResult<()> {
        py.import("sys")?
            .getattr("stderr")?
            .call_method1("write", (text,))?;
        Ok(())
    }
    fn flush(&self, py: Python<'_>) -> PyResult<()> {
        py.import("sys")?.getattr("stderr")?.call_method0("flush")?;
        Ok(())
    }
}

fn tagged(obj: &Obj<'_>, tag: &str) -> bool {
    obj.getattr(tag)
        .and_then(|v| v.is_truthy())
        .unwrap_or(false)
}

fn configure(handler: &Obj<'_>, level: i32, scan: bool) -> PyResult<()> {
    let py = handler.py();
    handler.call_method1("setLevel", (level,))?;
    let formatter = py
        .import("logging")?
        .call_method1("Formatter", (FORMAT, "%Y-%m-%d %H:%M:%S"))?;
    handler.call_method1("setFormatter", (formatter,))?;
    handler.call_method1("addFilter", (wrap_pyfunction!(annotate, py)?,))?;
    if scan {
        handler.setattr(SCAN, true)?;
    }
    Ok(())
}

fn attach(py: Python<'_>, debug: Option<bool>, file: Option<&Obj<'_>>) -> PyResult<()> {
    let verbose = match debug {
        Some(value) => value,
        None => matches!(
            env(py, "STRIX_DEBUG", "")?
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "on" | "yes"
        ),
    };
    for name in ROOTS {
        let target = logger(py, name)?;
        target.call_method1("setLevel", (10,))?;
        target.setattr("propagate", false)?;
        if let Some(handler) = file {
            target.call_method1("addHandler", (handler,))?;
        }
        let handlers = target.getattr("handlers")?;
        if !handlers
            .cast::<PyList>()?
            .iter()
            .any(|h| tagged(&h, STREAM))
        {
            let stream = py
                .import("logging")?
                .call_method1("StreamHandler", (CurrentStderr,))?;
            configure(&stream, if verbose { 10 } else { 40 }, file.is_some())?;
            stream.call_method1("addFilter", (wrap_pyfunction!(quiet_sdk, py)?,))?;
            stream.setattr(STREAM, true)?;
            target.call_method1("addHandler", (stream,))?;
        }
    }
    Ok(())
}

#[pyfunction(signature=(*,debug=None))]
fn setup_console_logging(py: Python<'_>, debug: Option<bool>) -> PyResult<()> {
    configure_dependency_logging(py)?;
    attach(py, debug, None)
}

#[pyclass]
struct Teardown {
    done: bool,
}
#[pymethods]
impl Teardown {
    fn __call__(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.done {
            return Ok(());
        }
        for name in ROOTS {
            let target = logger(py, name)?;
            let snapshot = target.getattr("handlers")?.call_method0("copy")?;
            for handler in snapshot
                .cast::<PyList>()?
                .iter()
                .filter(|h| tagged(h, SCAN))
            {
                target.call_method1("removeHandler", (&handler,))?;
                let _ = handler.call_method0("flush");
                let _ = handler.call_method0("close");
            }
        }
        self.done = true;
        Ok(())
    }
}

#[pyfunction(signature=(run_dir,*,debug=None))]
fn setup_scan_logging(run_dir: &Obj<'_>, debug: Option<bool>) -> PyResult<Teardown> {
    let py = run_dir.py();
    configure_dependency_logging(py)?;
    run_dir.call_method(
        "mkdir",
        (),
        Some(&fields!(py, "parents" => true, "exist_ok" => true)),
    )?;
    let path = run_dir.call_method1("joinpath", ("strix.log",))?;
    let opts = fields!(py, "mode" => "a", "encoding" => "utf-8");
    let file = py
        .import("logging")?
        .call_method("FileHandler", (path,), Some(&opts))?;
    configure(&file, 10, true)?;
    attach(py, debug, Some(&file))?;
    for name in [
        "httpx",
        "httpcore",
        "urllib3",
        "litellm",
        "openai",
        "anthropic",
    ] {
        logger(py, name)?.call_method1("setLevel", (30,))?;
    }
    Ok(Teardown { done: false })
}
