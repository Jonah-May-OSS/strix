//! Reduce connection errors to bounded metadata. Never copy request
//! bodies, query strings or exception messages into the public result.
use pyo3::{
    exceptions::{PyOverflowError, PyTypeError, PyValueError},
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
use std::collections::{BTreeSet, HashSet};

type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;
const PRIORITY: [&str; 8] = [
    "auth",
    "permission",
    "rate_limit",
    "server",
    "protocol",
    "timeout",
    "transport",
    "unknown",
];

#[pyfunction]
fn retryable(info: &Obj<'_>) -> PyResult<bool> {
    let kind = info.getattr("kind")?;
    Ok(!kind.eq("auth")? && !kind.eq("permission")?)
}

fn retry_after(value: &Obj<'_>) -> PyResult<Option<f64>> {
    if !value.is_truthy()? {
        return Ok(None);
    }
    let py = value.py();
    match py.import("builtins")?.call_method1("float", (value,)) {
        Ok(seconds) => return Ok(Some(seconds.extract::<f64>()?.max(0.0))),
        Err(e) if e.is_instance_of::<PyValueError>(py) => (),
        Err(e) => return Err(e),
    }
    let parsed = (|| -> PyResult<f64> {
        let mut date = py
            .import("email.utils")?
            .call_method1("parsedate_to_datetime", (value,))?;
        let dt = py.import("datetime")?;
        let utc = dt.getattr("UTC")?;
        if date.getattr("tzinfo")?.is_none() {
            let kwargs = PyDict::new(py);
            kwargs.set_item("tzinfo", &utc)?;
            date = date.call_method("replace", (), Some(&kwargs))?;
        }
        let now = dt.getattr("datetime")?.call_method1("now", (utc,))?;
        date.sub(now)?.call_method0("total_seconds")?.extract()
    })();
    match parsed {
        Ok(seconds) => Ok(Some(seconds.max(0.0))),
        Err(e)
            if e.is_instance_of::<PyTypeError>(py)
                || e.is_instance_of::<PyValueError>(py)
                || e.is_instance_of::<PyOverflowError>(py) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn status_kind(status: i64) -> &'static str {
    match status {
        401 => "auth",
        403 => "permission",
        429 => "rate_limit",
        500..=599 => "server",
        400..=499 => "protocol",
        _ => "unknown",
    }
}

fn from_response<'p>(module: &Module<'p>, response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let status = response.getattr("status_code")?.extract::<i64>()?;
    let request = response.getattr("request")?;
    let delay = retry_after(
        &response
            .getattr("headers")?
            .call_method1("get", ("Retry-After",))?,
    )?;
    module.call_method1(
        "FailureInfo",
        (
            status_kind(status),
            status,
            response.getattr("reason_phrase")?,
            delay,
            request.getattr("method")?,
            request.getattr("url")?.getattr("path")?,
        ),
    )
}

fn direct<'p>(module: &Module<'p>, exc: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let py = module.py();
    let http = py.import("httpx")?;
    if exc.is_instance(&http.getattr("HTTPStatusError")?)? {
        return Ok(Some(from_response(module, &exc.getattr("response")?)?));
    }
    let info = |kind: &str, reason: &str| {
        module
            .call_method1("FailureInfo", (kind, py.None(), reason))
            .map(Some)
    };
    if exc.is_instance(&py.import("agents.exceptions")?.getattr("UserError")?)? {
        let message = exc.str()?;
        let re = py.import("re")?;
        let found = re.call_method1(
            "search",
            (
                r"\bHTTP error\s+(\d{3})\b",
                &message,
                re.getattr("IGNORECASE")?,
            ),
        )?;
        if !found.is_none() {
            let status = py
                .import("builtins")?
                .call_method1("int", (found.call_method1("group", (1,))?,))?
                .extract::<i64>()?;
            return Ok(Some(module.call_method1(
                "FailureInfo",
                (status_kind(status), status, format!("HTTP {status}")),
            )?));
        }
        if message.contains("Connection timeout.")? {
            return info("timeout", "request timed out");
        }
        if message.contains("Connection lost.")? || message.contains("Request failed.")? {
            return info("transport", "transport error");
        }
        return Ok(None);
    }
    for (source, name, kind, reason) in [
        ("httpx", "TimeoutException", "timeout", "request timed out"),
        ("httpx", "TransportError", "transport", "transport error"),
        (
            "mcp.shared.exceptions",
            "McpError",
            "protocol",
            "MCP protocol error",
        ),
        ("builtins", "TimeoutError", "timeout", "request timed out"),
        ("anyio", "BrokenResourceError", "transport", "stream closed"),
        ("anyio", "ClosedResourceError", "transport", "stream closed"),
        ("anyio", "EndOfStream", "transport", "stream closed"),
        ("builtins", "OSError", "transport", "connection error"),
    ] {
        if exc.is_instance(&py.import(source)?.getattr(name)?)? {
            return info(kind, reason);
        }
    }
    Ok(None)
}

fn type_names(exc: &Obj<'_>, group: &Obj<'_>) -> PyResult<String> {
    if !exc.is_instance(group)? {
        return exc.get_type().getattr("__name__")?.extract();
    }
    let mut names = BTreeSet::new();
    for member in exc.getattr("exceptions")?.try_iter()? {
        names.insert(type_names(&member?, group)?);
    }
    Ok(names.into_iter().collect::<Vec<_>>().join(","))
}

#[pyfunction(pass_module)]
fn classify<'p>(module: &Module<'p>, exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = module.py();
    let group = py.import("builtins")?.getattr("BaseExceptionGroup")?;
    let mut seen = HashSet::new();
    let mut stack = vec![exc.clone()];
    let mut best = None;
    let mut rank = PRIORITY.len();
    while let Some(current) = stack.pop() {
        if current.is_none() || !seen.insert(current.as_ptr()) {
            continue;
        }
        if let Some(info) = direct(module, &current)? {
            let kind = info.getattr("kind")?.extract::<String>()?;
            if let Some(index) = PRIORITY.iter().position(|name| *name == kind) {
                if index < rank {
                    best = Some(info);
                    rank = index;
                }
            }
        }
        // Push in reverse so the first equally specific exception wins.
        stack.push(current.getattr("__context__")?);
        stack.push(current.getattr("__cause__")?);
        if current.is_instance(&group)? {
            let children = current.getattr("exceptions")?;
            for i in (0..children.len()?).rev() {
                stack.push(children.get_item(i)?);
            }
        }
    }
    if let Some(info) = best {
        return Ok(info);
    }
    module.call_method1(
        "FailureInfo",
        (
            "unknown",
            py.None(),
            format!("unclassified {}", type_names(exc, &group)?),
        ),
    )
}

#[pyclass(module = "strix.tools.mcp.failures")]
struct HttpStatusRecorder {
    failure: Option<Py<PyAny>>,
}

#[pyfunction]
async fn record(recorder: Py<HttpStatusRecorder>, response: Py<PyAny>) -> PyResult<()> {
    Python::attach(|py| {
        let response = response.bind(py);
        let status = response.getattr("status_code")?.extract::<i64>()?;
        let mut state = recorder.borrow_mut(py);
        if (200..300).contains(&status) {
            if let Some(info) = &state.failure {
                if info.bind(py).getattr("kind")?.eq("auth")? {
                    state.failure = None;
                }
            }
        } else {
            state.failure =
                Some(from_response(&py.import("strix.tools.mcp.failures")?, response)?.unbind());
        }
        Ok(())
    })
}

#[pymethods]
impl HttpStatusRecorder {
    #[new]
    fn new() -> Self {
        Self { failure: None }
    }

    fn take(&mut self) -> Option<Py<PyAny>> {
        self.failure.take()
    }

    fn __call__<'p>(slf: Py<Self>, py: Python<'p>, response: Py<PyAny>) -> PyResult<Obj<'p>> {
        wrap_pyfunction!(record, py)?.call1((slf, response))
    }
}

// Only the public name and classified failure are available to the
// formatter. Never pass a live session or transport to the logger.
#[pyfunction]
fn session_label(name: &Obj<'_>, dead: &Obj<'_>) -> PyResult<String> {
    Ok(format!(
        "SupervisedMcpSession(name={}, dead={dead})",
        name.repr()?
    ))
}

#[pyfunction(signature=(name,failure,until,clock))]
fn unavailable_message(
    name: &Obj<'_>,
    failure: &Obj<'_>,
    until: Option<f64>,
    clock: &Obj<'_>,
) -> PyResult<String> {
    let name = name.repr()?;
    let detail = format!(
        "kind={}, status={}, reason={}",
        failure.getattr("kind")?,
        failure.getattr("status")?,
        failure.getattr("reason")?
    );
    Ok(if let Some(deadline) = until {
        let remaining = (deadline - clock.call0()?.extract::<f64>()?).max(0.);
        format!("MCP connection {name} is temporarily unavailable ({detail}); retrying in about {remaining:.0} seconds.")
    } else {
        format!("MCP connection {name} is unavailable ({detail}); it will not be retried.")
    })
}

#[pyfunction(signature=(logger,name,failure,event,attempt,delay=0.0))]
fn log_status(
    logger: &Obj<'_>,
    name: &str,
    failure: &Obj<'_>,
    event: &str,
    attempt: usize,
    delay: f64,
) -> PyResult<()> {
    let kind = failure.getattr("kind")?;
    let status = failure.getattr("status")?;
    match event {
        "skipped" => {
            let opts = PyDict::new(logger.py());
            opts.set_item("exc_info", true)?;
            logger.call_method(
                "warning",
                (
                    "Skipping MCP connection %r kind=%s status=%s attempt=1 delay=0",
                    name,
                    kind,
                    status,
                ),
                Some(&opts),
            )?;
        }
        "reviving" => {
            logger.call_method1(
                "info",
                (
                    "MCP connection %r revive started kind=%s status=%s attempt=1",
                    name,
                    kind,
                    status,
                ),
            )?;
        }
        "offline" => {
            logger.call_method1("error",("MCP connection %r permanently unavailable kind=%s status=%s reason=%s attempt=%d delay=0",name,kind,status,failure.getattr("reason")?,attempt))?;
        }
        "retry" | "quarantine" => {
            let message = if event == "retry" {
                "MCP connection %r retryable failure kind=%s status=%s reason=%s attempt=%d delay=%.2f"
            } else {
                "MCP connection %r quarantined kind=%s status=%s reason=%s attempt=%d delay=%.2f"
            };
            logger.call_method1(
                "warning",
                (
                    message,
                    name,
                    kind,
                    status,
                    failure.getattr("reason")?,
                    attempt,
                    delay,
                ),
            )?;
        }
        _ => return Err(PyValueError::new_err("unknown connection log event")),
    }
    Ok(())
}

// Queue records retain their Python dataclass contract. String annotations
// avoid importing the optional client SDK while loading failure metadata.
fn session_records(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let dc = py.import("dataclasses")?;
    let opts = PyDict::new(py);
    opts.set_item("module", "dataclasses")?;
    let fields = PyList::empty(py);
    for (name, annotation) in [
        ("value", "Any"),
        ("dead", "bool"),
        ("call_failure", "FailureInfo | None"),
    ] {
        let defaults = PyDict::new(py);
        if name == "dead" {
            defaults.set_item("default", false)?;
        } else {
            defaults.set_item("default", py.None())?;
        }
        fields.append((
            name,
            annotation,
            dc.call_method("field", (), Some(&defaults))?,
        ))?;
    }
    let request = PyList::new(
        py,
        [
            ("job", "Job"),
            ("future", "asyncio.Future[_Outcome]"),
            ("phase", "_Phase"),
        ],
    )?;
    for (name, columns) in [("_Outcome", fields), ("_Request", request)] {
        let class = dc.call_method("make_dataclass", (name, columns), Some(&opts))?;
        class.setattr("__module__", "strix.tools.mcp.session")?;
        m.add(name, class)?;
    }
    Ok(())
}

mod health;
pub fn register(module: &Module<'_>) -> PyResult<()> {
    session_records(module)?;
    module.add_class::<health::SessionHealth>()?;
    let py = module.py();
    module.add_function(wrap_pyfunction!(health::call_semaphore, module)?)?;
    let base = py.get_type::<pyo3::exceptions::PyRuntimeError>();
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.tools.mcp.session")?;
    attrs.set_item(
        "__doc__",
        "The connection is unavailable temporarily or permanently.",
    )?;
    let name = "McpConnectionUnavailableError";
    module.add(name, base.get_type().call1((name, (&base,), attrs))?)?;
    let typing = py.import("typing")?;
    let kind = typing
        .getattr("Literal")?
        .get_item(PyTuple::new(py, PRIORITY)?)?;
    module.add("FailureKind", &kind)?;
    // Retain dataclass equality, hashing and serialization for SDK consumers.
    let dc = py.import("dataclasses")?;
    let fields = PyList::empty(py);
    fields.append(("kind", kind))?;
    let defaults = PyDict::new(py);
    defaults.set_item("default", py.None())?;
    for (name, ty) in [
        ("status", "int"),
        ("reason", "str"),
        ("retry_after", "float"),
        ("request_method", "str"),
        ("request_path", "str"),
    ] {
        let annotation = typing
            .getattr("Optional")?
            .get_item(py.import("builtins")?.getattr(ty)?)?;
        fields.append((
            name,
            annotation,
            dc.call_method("field", (), Some(&defaults))?,
        ))?;
    }
    let namespace = PyDict::new(py);
    namespace.set_item(
        "retryable",
        py.import("builtins")?
            .call_method1("property", (wrap_pyfunction!(retryable, module)?,))?,
    )?;
    let opts = PyDict::new(py);
    opts.set_item("frozen", true)?;
    opts.set_item("namespace", namespace)?;
    opts.set_item("module", module.name()?)?;
    module.add(
        "FailureInfo",
        dc.call_method("make_dataclass", ("FailureInfo", fields), Some(&opts))?,
    )?;
    module.add_function(wrap_pyfunction!(session_label, module)?)?;
    module.add_function(wrap_pyfunction!(unavailable_message, module)?)?;
    module.add_function(wrap_pyfunction!(log_status, module)?)?;
    module.add_function(wrap_pyfunction!(classify, module)?)?;
    module.add_class::<HttpStatusRecorder>()
}
