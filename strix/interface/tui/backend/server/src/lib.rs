//! Lazy terminal transport. Offline history imports never initialize the server.
use pyo3::{prelude::*, types::PyDict};

#[pyfunction]
fn initialize(owner: &Bound<'_, PyAny>, controller: &Bound<'_, PyAny>) -> PyResult<()> {
    owner.call_method1("_init_frames", (controller,))?;
    Ok(())
}

#[pymodule(gil_used = true)]
fn server(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let backend = py.import("strix.interface.tui.backend")?;
    register(m, &backend)
}

fn register(m: &Bound<'_, PyModule>, backend: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let protocol = backend.getattr("protocol")?;
    for field in [
        "MAX_COLLECTION_FRAME_BYTES",
        "MAX_COMMAND_BYTES",
        "decode_message",
        "envelope",
        "frame",
    ] {
        m.add(field, protocol.getattr(field)?)?;
    }
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("_HANDSHAKE_TIMEOUT", 10.0)?;
    m.add("_COLLECTIONS", ("agents", "events", "vulnerabilities"))?;
    let builtins = py.import("builtins")?;
    let ty = builtins.getattr("type")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    m.add(
        "_MessageTooLargeError",
        ty.call1((
            "_MessageTooLargeError",
            (builtins.getattr("ValueError")?,),
            &attrs,
        ))?,
    )?;
    // Preserve Python's instance dictionary, weak references and the existing
    // controller callback surface on the native frame implementation.
    let init = py
        .import("functools")?
        .call_method1("partialmethod", (wrap_pyfunction!(initialize, m)?,))?;
    attrs.set_item("__init__", init)?;
    attrs.set_item(
        "__doc__",
        "Serve one TUI child over an authenticated, connected socket.",
    )?;
    attrs.set_item(
        "_decode_message",
        builtins.call_method1("staticmethod", (m.getattr("decode_message")?,))?,
    )?;
    m.add(
        "TuiBackendServer",
        ty.call1((
            "TuiBackendServer",
            (backend.getattr("_DisplayFrames")?,),
            attrs,
        ))?,
    )
}

#[test]
fn server_binds_the_controller_once_and_keeps_decode_static() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "test_server")?;
        let backend = PyModule::new(py, "test_backend")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let init = mock.call0()?;
        let types = py.import("builtins")?;
        let attrs = PyDict::new(py);
        attrs.set_item("_init_frames", &init)?;
        backend.add(
            "_DisplayFrames",
            types.call_method1("type", ("Frames", (types.getattr("object")?,), attrs))?,
        )?;
        backend.add("protocol", mock.call0()?)?;
        register(&module, &backend)?;
        let controller = mock.call0()?;
        let instance = module.call_method1("TuiBackendServer", (&controller,))?;
        init.call_method1("assert_called_once_with", (controller,))?;
        assert!(instance
            .getattr("_decode_message")?
            .is(&module.getattr("decode_message")?));
        assert!(module
            .getattr("_MessageTooLargeError")?
            .cast::<pyo3::types::PyType>()?
            .is_subclass_of::<pyo3::exceptions::PyValueError>()?);
        Ok(())
    })
}
