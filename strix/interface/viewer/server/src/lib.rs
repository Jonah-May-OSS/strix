//! Load the standard library HTTP server only when an interactive viewer
//! is requested. Each listener has its own handler class and session state.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

#[pyfunction(pass_module)]
fn _make_handler<'p>(
    module: &Bound<'p, PyModule>,
    state: &Bound<'p, PyAny>,
) -> PyResult<Bound<'p, PyAny>> {
    let py = module.py();
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", module.name()?)?;
    attrs.set_item("_viewer_state", state)?;
    let bases = (
        module.getattr("_ReportHandler")?,
        module.getattr("BaseHTTPRequestHandler")?,
    );
    py.import("builtins")?
        .call_method1("type", ("ViewerHandler", bases, attrs))
}

// The TUI also has a server package. Use distinct Cargo artifact names and
// export the name expected by CPython at strix.interface.viewer.server.
#[pymodule(gil_used = true)]
fn server(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let viewer = py.import("strix.interface.viewer")?;
    let public = ["authorized_url", "bundle_is_built", "serve"];
    for name in public
        .into_iter()
        .chain(["_ReportHandler", "_ViewerState", "_open_browser"])
    {
        m.add(name, viewer.getattr(name)?)?;
    }
    m.add(
        "BaseHTTPRequestHandler",
        py.import("http.server")?
            .getattr("BaseHTTPRequestHandler")?,
    )?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add_function(wrap_pyfunction!(_make_handler, m)?)?;
    m.add("__all__", PyList::new(py, public)?)
}

#[test]
fn listeners_do_not_share_session_state() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "server")?;
        server(&module)?;
        let left = PyDict::new(py);
        let right = PyDict::new(py);
        let a = _make_handler(&module, &left)?;
        let b = _make_handler(&module, &right)?;
        assert!(!a.is(&b));
        assert!(a.getattr("_viewer_state")?.is(left));
        assert!(b.getattr("_viewer_state")?.is(right));
        Ok(())
    })
}
