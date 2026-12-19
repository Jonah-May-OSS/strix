use super::*;
use pyo3::types::PyTuple;

pub const VERSION: u8 = 3;
const CAPABILITIES: [&str; 5] = [
    "state-revisions",
    "collection-deltas",
    "structured-command-errors",
    "agents-collection",
    "action-approvals",
];
pub const FRAME_LIMIT: usize = 4 * 1024 * 1024;
pyo3::create_exception!(
    protocol,
    ProtocolHandshakeError,
    pyo3::exceptions::PyRuntimeError
);

#[pyfunction(signature=(message_type,payload,*,request_id=None))]
fn envelope<'p>(
    py: Python<'p>,
    message_type: &str,
    payload: &Obj<'p>,
    request_id: Option<&str>,
) -> PyResult<Map<'p>> {
    let result = kw!(py,"version"=>VERSION,"type"=>message_type,"payload"=>payload);
    if let Some(id) = request_id.filter(|id| !id.is_empty()) {
        result.set_item("request_id", id)?;
    }
    Ok(result)
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("PROTOCOL_VERSION", VERSION)?;
    m.add("PROTOCOL_CAPABILITIES", PyTuple::new(py, CAPABILITIES)?)?;
    m.add("MAX_COMMAND_BYTES", 64 * 1024)?;
    m.add("MAX_COLLECTION_FRAME_BYTES", FRAME_LIMIT)?;
    m.add(
        "ProtocolHandshakeError",
        py.get_type::<ProtocolHandshakeError>(),
    )?;
    export!(m, envelope, validate_ready, structured_error)
}

#[test]
fn go_protocol_agrees() {
    let go = include_str!("../../internal/protocol/protocol.go");
    assert!(go
        .lines()
        .any(|l| l == format!("const Version = {VERSION}")));
    let (_, body) = go.split_once("var Capabilities = []string{").unwrap();
    let declared: Vec<_> = body
        .split_once('}')
        .unwrap()
        .0
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches(',').trim_matches('"'))
        .collect();
    assert_eq!(declared, CAPABILITIES);
}

fn decoded<'p>(raw: &Bound<'p, PyBytes>) -> PyResult<Obj<'p>> {
    raw.py()
        .import("json")?
        .call_method1("loads", (raw.call_method1("decode", ("utf-8",))?,))
}

#[pyfunction]
fn validate_ready(raw: &Bound<'_, PyBytes>) -> PyResult<()> {
    let message = decoded(raw)?;
    if !message.is_instance_of::<PyDict>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "TUI ready message must be an object",
        ));
    }
    let version = get(&message, "version")?;
    if !version.eq(VERSION)? {
        return Err(PyValueError::new_err(format!(
            "TUI protocol mismatch: expected v{VERSION}, received v{version}"
        )));
    }
    if !get(&message, "type")?.eq("ready")? {
        return Err(PyValueError::new_err(
            "TUI protocol handshake expected ready",
        ));
    }
    let payload = get(&message, "payload")?;
    if !payload.is_instance_of::<PyDict>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "TUI ready payload must be an object",
        ));
    }
    if !get(&payload, "capabilities")?.eq(PyList::new(raw.py(), CAPABILITIES)?)? {
        return Err(PyValueError::new_err("TUI protocol capability mismatch"));
    }
    Ok(())
}

#[pyfunction]
fn structured_error<'p>(exc: &Obj<'p>) -> PyResult<Map<'p>> {
    use pyo3::exceptions::{PyRuntimeError, PyTypeError};
    let py = exc.py();
    let (code, retryable) = if exc.is_instance_of::<PyOSError>() {
        ("persistence_error", true)
    } else if exc.is_instance_of::<PyTypeError>() || exc.is_instance_of::<PyValueError>() {
        ("invalid_request", false)
    } else if exc.is_instance_of::<PyRuntimeError>() {
        ("command_failed", false)
    } else {
        py.import("strix.interface.tui.backend.server")?
            .getattr("logger")?
            .call_method(
                "exception",
                ("Unhandled TUI command error",),
                Some(&kw!(py,"exc_info"=>exc)),
            )?;
        return Ok(
            kw!(py,"code"=>"internal_error","message"=>"The command failed unexpectedly","retryable"=>true),
        );
    };
    Ok(kw!(py,"code"=>code,"message"=>exc.str()?,"retryable"=>retryable))
}

#[test]
fn ready_requires_ordered_capabilities() -> PyResult<()> {
    Python::attach(|py| {
        let payload = kw!(py,"capabilities"=>PyList::new(py,CAPABILITIES)?);
        let ready = envelope(py, "ready", &payload, None)?;
        let encode = || -> PyResult<Bound<'_, PyBytes>> {
            let bytes = py
                .import("json")?
                .call_method1("dumps", (&ready,))?
                .call_method0("encode")?;
            Ok(bytes.cast_into::<PyBytes>()?)
        };
        validate_ready(&encode()?)?;
        payload.set_item(
            "capabilities",
            PyList::new(py, CAPABILITIES.into_iter().rev())?,
        )?;
        assert!(validate_ready(&encode()?)
            .unwrap_err()
            .is_instance_of::<PyValueError>(py));
        Ok(())
    })
}
