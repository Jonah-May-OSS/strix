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
    export!(m, envelope)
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
