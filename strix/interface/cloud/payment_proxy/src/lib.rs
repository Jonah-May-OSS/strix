//! Wallet transport. The trusted host owns the fixed destination, body and
//! account headers. Only the expected body is sent to the loopback worker.
use pyo3::{
    exceptions::{PyException, PyFileNotFoundError, PyOSError, PyRuntimeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};

type Obj<'p> = Bound<'p, PyAny>;
const LIMIT: usize = 1024 * 1024;
const CHUNK: usize = 64 * 1024;

#[pyclass(module = "strix.interface.cloud.payment_proxy", frozen, eq, hash)]
#[derive(PartialEq, Hash)]
struct WalletUpstreamResponse {
    #[pyo3(get)]
    status_code: i32,
    body: Vec<u8>,
}

#[pymethods]
impl WalletUpstreamResponse {
    #[new]
    fn new(status_code: i32, body: &[u8]) -> Self {
        Self {
            status_code,
            body: body.to_vec(),
        }
    }
    #[getter]
    fn body<'p>(&self, py: Python<'p>) -> Bound<'p, PyBytes> {
        PyBytes::new(py, &self.body)
    }
}

fn bounded(response: &Obj<'_>, limit: usize) -> PyResult<Option<Vec<u8>>> {
    let py = response.py();
    let length = response
        .getattr("headers")?
        .call_method1("get", ("Content-Length",))?;
    if length.is_truthy()? {
        match py.import("builtins")?.call_method1("int", (length,)) {
            Ok(n) if n.gt(limit)? => return Ok(None),
            Err(e) if !e.is_instance_of::<PyValueError>(py) => return Err(e),
            _ => (),
        }
    }
    let opts = PyDict::new(py);
    opts.set_item("chunk_size", CHUNK)?;
    let mut body = Vec::new();
    for chunk in response
        .call_method("iter_content", (), Some(&opts))?
        .try_iter()?
    {
        let chunk = chunk?;
        if !chunk.is_truthy()? {
            continue;
        }
        let bytes = chunk.cast::<PyBytes>()?.as_bytes();
        // The advertised length may be absent, wrong or measured before decompression.
        if bytes.len() > limit - body.len() {
            return Ok(None);
        }
        body.extend_from_slice(bytes);
    }
    Ok(Some(body))
}

fn encoded<'p>(py: Python<'p>, body: &[u8]) -> PyResult<Obj<'p>> {
    py.import("base64")?
        .call_method1("b64encode", (PyBytes::new(py, body),))
}

fn reply<'p>(py: Python<'p>, status: i32, headers: &Obj<'p>, body: &[u8]) -> PyResult<Obj<'p>> {
    let result = PyDict::new(py);
    result.set_item("status", status)?;
    result.set_item("headers", headers)?;
    result.set_item("body", encoded(py, body)?.call_method0("decode")?)?;
    Ok(result.into_any())
}

fn unavailable<'p>(py: Python<'p>, message: &str) -> PyResult<Obj<'p>> {
    let body = PyDict::new(py);
    body.set_item("error", message)?;
    let json = py
        .import("json")?
        .call_method1("dumps", (body,))?
        .extract::<String>()?;
    reply(
        py,
        502,
        PyList::new(py, [("Content-Type", "application/json")])?.as_any(),
        json.as_bytes(),
    )
}

fn stop_child(child: &Obj<'_>) -> PyResult<()> {
    if child.call_method0("poll")?.is_none() {
        if let Err(e) = child.call_method0("kill") {
            if !e.is_instance_of::<PyOSError>(child.py()) {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn write_line(stream: &Obj<'_>, body: &[u8]) -> PyResult<()> {
    let mut frame = body.to_vec();
    frame.push(b'\n');
    stream.call_method1("write", (PyBytes::new(stream.py(), &frame),))?;
    stream.call_method0("flush")?;
    Ok(())
}

#[pyclass(frozen)]
struct BillingHost {
    url: String,
    token: String,
    workspace: Option<String>,
    body: Vec<u8>,
    timeout: f64,
    observer: Option<Py<PyAny>>,
    limit: usize,
}

impl BillingHost {
    fn submit<'p>(&self, py: Python<'p>, headers: &Obj<'p>) -> PyResult<Obj<'p>> {
        headers.set_item("X-Strix-Authorization", format!("Bearer {}", self.token))?;
        if let Some(workspace) = self.workspace.as_ref().filter(|s| !s.is_empty()) {
            headers.set_item("X-Strix-Workspace", workspace)?;
        }
        let opts = PyDict::new(py);
        opts.set_item("headers", headers)?;
        opts.set_item("data", PyBytes::new(py, &self.body))?;
        opts.set_item("timeout", self.timeout)?;
        opts.set_item("allow_redirects", false)?;
        opts.set_item("stream", true)?;
        let requests = py.import("requests")?;
        let fetch = || -> PyResult<_> {
            let response = requests.call_method("request", ("POST", &self.url), Some(&opts))?;
            let read = || -> PyResult<_> {
                let Some(data) = bounded(&response, self.limit)? else {
                    return Ok(None);
                };
                let status = response.getattr("status_code")?.extract::<i32>()?;
                let fields = response.getattr("headers")?.call_method0("items")?;
                let fields = py.import("builtins")?.call_method1("list", (fields,))?;
                Ok(Some((status, fields, data)))
            };
            let result = read();
            response.call_method0("close")?;
            result
        };
        let (status, fields, data) = match fetch() {
            Ok(Some(result)) => result,
            Ok(None) => return unavailable(py, "Strix billing response was too large"),
            Err(e) if e.is_instance(py, &requests.getattr("RequestException")?) => {
                return unavailable(py, "Could not reach the Strix billing endpoint")
            }
            Err(e) => return Err(e),
        };
        let result = reply(py, status, &fields, &data)?;
        if let Some(observer) = &self.observer {
            let receipt = WalletUpstreamResponse {
                status_code: status,
                body: data,
            };
            if let Err(e) = observer.call1(py, (receipt,)) {
                if !e.is_instance_of::<PyException>(py) {
                    return Err(e);
                }
            }
        }
        Ok(result)
    }

    fn pump(&self, py: Python<'_>, child: &Obj<'_>, stopped: &Obj<'_>) -> PyResult<()> {
        let json = py.import("json")?;
        let input = child.getattr("stdin")?;
        for line in child.getattr("stdout")?.try_iter()? {
            if stopped.call_method0("is_set")?.is_truthy()? {
                break;
            }
            let pairs = json.call_method1("loads", (line?,))?;
            let headers = py.import("builtins")?.call_method1("dict", (pairs,))?;
            let result = self.submit(py, &headers)?;
            if stopped.call_method0("is_set")?.is_truthy()? {
                break;
            }
            let text = json.call_method1("dumps", (result,))?.extract::<String>()?;
            write_line(&input, text.as_bytes())?;
        }
        Ok(())
    }
}

#[pymethods]
impl BillingHost {
    fn serve(&self, py: Python<'_>, child: &Obj<'_>, stopped: &Obj<'_>) -> PyResult<()> {
        let result = self.pump(py, child, stopped);
        // A lost payment result must not cause a replay.
        stop_child(child)?;
        match result {
            Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
                Ok(())
            }
            other => other,
        }
    }
}

struct Active {
    child: Py<PyAny>,
    stopped: Py<PyAny>,
    thread: Py<PyAny>,
}

impl Active {
    fn close(self, py: Python<'_>) -> PyResult<()> {
        let child = self.child.bind(py);
        let stop = || -> PyResult<()> {
            self.stopped.call_method0(py, "set")?;
            stop_child(child)?;
            let thread = self.thread.bind(py);
            if thread.call_method0("is_alive")?.is_truthy()? {
                thread.call_method1("join", (1,))?;
            }
            Ok(())
        };
        let result = stop();
        child.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        result
    }
}

#[pyclass]
struct WalletBridge {
    host: Option<Py<BillingHost>>,
    active: Option<Active>,
}

fn start<'p>(
    py: Python<'p>,
    host: &Bound<'p, BillingHost>,
    child: &Obj<'p>,
    native: &Bound<'p, PyModule>,
) -> PyResult<(String, Active)> {
    let threading = py.import("threading")?;
    let stopped = threading.call_method0("Event")?;
    let options = PyDict::new(py);
    options.set_item("target", host.getattr("serve")?)?;
    options.set_item("args", (child, &stopped))?;
    options.set_item("name", "strix-wallet-host")?;
    options.set_item("daemon", true)?;
    let thread = threading.call_method("Thread", (), Some(&options))?;
    let deadline = native.call_method1("_Deadline", (child,))?;
    let handshake = || -> PyResult<String> {
        deadline.call_method1("arm", (10,))?;
        let data = encoded(py, &host.get().body)?;
        write_line(&child.getattr("stdin")?, data.cast::<PyBytes>()?.as_bytes())?;
        child
            .getattr("stdout")?
            .call_method0("readline")?
            .call_method1("decode", ("ascii",))?
            .call_method0("strip")?
            .extract()
    };
    let url = handshake();
    deadline.call_method0("close")?;
    let url = url?;
    if !url.starts_with("http://127.0.0.1:") {
        return Err(PyOSError::new_err("Wallet bridge failed to bind loopback"));
    }
    thread.call_method0("start")?;
    Ok((
        url,
        Active {
            child: child.clone().unbind(),
            stopped: stopped.unbind(),
            thread: thread.unbind(),
        },
    ))
}

#[pymethods]
impl WalletBridge {
    fn __enter__(&mut self, py: Python<'_>) -> PyResult<String> {
        let host = self
            .host
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("Wallet bridge already used"))?;
        let native = py.import("strix.interface.viewer.native")?;
        let binary = native.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
        if binary.is_none() {
            return Err(PyFileNotFoundError::new_err(
                "Install the matching strix-report for the wallet bridge",
            ));
        }
        let sub = py.import("subprocess")?;
        let opts = PyDict::new(py);
        opts.set_item("stdin", sub.getattr("PIPE")?)?;
        opts.set_item("stdout", sub.getattr("PIPE")?)?;
        opts.set_item("stderr", sub.getattr("DEVNULL")?)?;
        opts.set_item("env", native.call_method0("_environment")?)?;
        let args = PyList::new(
            py,
            [binary.str()?.extract::<String>()?, "wallet-bridge".into()],
        )?;
        let child = sub
            .call_method("Popen", (args,), Some(&opts))?
            .call_method0("__enter__")?;
        match start(py, host.bind(py), &child, &native) {
            Ok((url, active)) => {
                self.active = Some(active);
                Ok(url)
            }
            Err(e) => {
                let result = stop_child(&child);
                child.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
                result?;
                Err(e)
            }
        }
    }

    fn __exit__(
        &mut self,
        py: Python<'_>,
        _ty: &Obj<'_>,
        _value: &Obj<'_>,
        _tb: &Obj<'_>,
    ) -> PyResult<()> {
        if let Some(active) = self.active.take() {
            active.close(py)?;
        }
        Ok(())
    }
}

#[pyfunction(pass_module,signature=(*,upstream_url,api_token,workspace_id=None,expected_body,timeout=None,response_observer=None))]
fn wallet_payment_bridge(
    module: &Bound<'_, PyModule>,
    upstream_url: String,
    api_token: String,
    workspace_id: Option<String>,
    expected_body: &[u8],
    timeout: Option<f64>,
    response_observer: Option<Py<PyAny>>,
) -> PyResult<WalletBridge> {
    let host = BillingHost {
        url: upstream_url,
        token: api_token,
        workspace: workspace_id,
        body: expected_body.to_vec(),
        timeout: timeout.filter(|n| *n != 0.0).unwrap_or(120.0),
        observer: response_observer,
        limit: module.getattr("_MAX_UPSTREAM_RESPONSE_BYTES")?.extract()?,
    };
    Ok(WalletBridge {
        host: Some(Py::new(module.py(), host)?),
        active: None,
    })
}

#[pymodule(gil_used = true)]
fn payment_proxy(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("_MAX_UPSTREAM_RESPONSE_BYTES", LIMIT)?;
    m.add_class::<WalletUpstreamResponse>()?;
    m.add_function(wrap_pyfunction!(wallet_payment_bridge, m)?)
}

#[cfg(test)]
mod tests;
