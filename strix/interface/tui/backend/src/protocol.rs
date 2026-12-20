use super::*;
use pyo3::types::PyTuple;

pub const VERSION: u8 = 3;
pub(super) const CAPABILITIES: [&str; 5] = [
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
pub(super) fn envelope<'p>(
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
    export!(
        m,
        envelope,
        validate_ready,
        structured_error,
        decode_message,
        error_identity,
        frame_size,
        frame
    )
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
pub(super) fn validate_ready(raw: &Bound<'_, PyBytes>) -> PyResult<()> {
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
pub(super) fn structured_error<'p>(exc: &Obj<'p>) -> PyResult<Map<'p>> {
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

// Wire lengths are big-endian. Check the peer's advertised size before
// allocating a buffer or asking the event loop to read the payload.
#[pyfunction]
pub(super) fn frame_size(header: &[u8], maximum: usize) -> PyResult<usize> {
    use pyo3::exceptions::PyConnectionError;
    let bytes: [u8; 4] = header
        .try_into()
        .map_err(|_| PyConnectionError::new_err("invalid TUI IPC frame header"))?;
    let size = u32::from_be_bytes(bytes) as usize;
    if size == 0 || size > maximum {
        return Err(PyConnectionError::new_err(format!(
            "invalid TUI IPC frame size: {size}"
        )));
    }
    Ok(size)
}

#[pyfunction]
fn frame<'p>(py: Python<'p>, raw: &[u8]) -> PyResult<Bound<'p, PyBytes>> {
    let size = u32::try_from(raw.len())
        .map_err(|_| PyValueError::new_err("TUI IPC frame exceeds wire limit"))?;
    PyBytes::new_with(py, raw.len() + 4, |out| {
        out[..4].copy_from_slice(&size.to_be_bytes());
        out[4..].copy_from_slice(raw);
        Ok(())
    })
}

type Command<'p> = (Obj<'p>, Obj<'p>, Map<'p>);

#[pyfunction]
fn decode_message<'p>(raw: &Bound<'p, PyBytes>) -> PyResult<Command<'p>> {
    use pyo3::exceptions::PyTypeError;
    let message = decoded(raw)?;
    let object = message
        .cast::<PyDict>()
        .map_err(|_| PyTypeError::new_err("message must be an object"))?;
    let id = get(&message, "request_id")?;
    if !id.is_instance_of::<PyString>() || !id.is_truthy()? {
        return Err(PyValueError::new_err(
            "command request_id must be a non-empty string",
        ));
    }
    if !get(&message, "version")?.eq(VERSION)? {
        return Err(PyValueError::new_err(format!(
            "unsupported protocol version; expected {VERSION}"
        )));
    }
    let name = get(&message, "type")?;
    let payload = object
        .get_item("payload")?
        .unwrap_or_else(|| PyDict::new(raw.py()).into_any());
    if !name.is_instance_of::<PyString>() || !payload.is_instance_of::<PyDict>() {
        return Err(PyTypeError::new_err("invalid command envelope"));
    }
    if name.len()? > 128 {
        return Err(PyValueError::new_err("command name exceeds 128 characters"));
    }
    Ok((id, name, payload.cast_into::<PyDict>()?))
}

// Only reparse on a validation failure. A valid ID lets the UI associate
// an error with its request even when the rest of the envelope is invalid.
#[pyfunction]
pub(super) fn error_identity<'p>(raw: &Bound<'p, PyBytes>) -> PyResult<(Option<Obj<'p>>, Obj<'p>)> {
    let py = raw.py();
    let empty = PyString::new(py, "").into_any();
    let message = match decoded(raw) {
        Ok(value) if value.is_instance_of::<PyDict>() => value,
        Err(e) if !e.is_instance_of::<PyException>(py) => return Err(e),
        _ => return Ok((None, empty)),
    };
    let id = get(&message, "request_id")?;
    if !id.is_instance_of::<PyString>() || !id.is_truthy()? {
        return Ok((None, empty));
    }
    let name = get(&message, "type")?;
    let label = if name.is_instance_of::<PyString>() {
        name.get_item(pyo3::types::PySlice::new(py, 0, 128, 1))?
    } else {
        empty
    };
    Ok((Some(id), label))
}

#[test]
fn wire_header_and_limits() -> PyResult<()> {
    Python::attach(|py| {
        let bytes = frame(py, b"hello")?;
        assert_eq!(bytes.as_bytes(), b"\x00\x00\x00\x05hello");
        let header = &bytes.as_bytes()[..4];
        assert_eq!(frame_size(header, 5)?, 5);
        assert!(frame_size(header, 4).is_err());
        assert!(frame_size(&[0; 4], 5).is_err());
        assert!(frame_size(&[0; 3], 5).is_err());
        Ok(())
    })
}

#[test]
fn correlate_rejected_commands_without_accepting_invalid_payloads() -> PyResult<()> {
    Python::attach(|py| {
        let raw = PyBytes::new(py, br#"{"version":3,"type":"status","request_id":"1"}"#);
        assert!(decode_message(&raw)?.2.is_empty());
        let invalid = PyBytes::new(
            py,
            br#"{"version":3,"type":"status","request_id":"1","payload":[]}"#,
        );
        assert!(decode_message(&invalid).is_err());
        let (id, name) = error_identity(&invalid)?;
        assert!(id.unwrap().eq("1")?);
        assert!(name.eq("status")?);
        assert!(error_identity(&PyBytes::new(py, b"\xff"))?.0.is_none());
        Ok(())
    })
}
