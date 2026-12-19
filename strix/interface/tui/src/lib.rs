#[macro_use]
#[path = "../../shared/api.rs"]
mod api;
use api::*;
#[path = "../../../await_sdk.rs"]
mod await_sdk;
mod output;
mod transport;

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    let module = match name {
        "TuiLiveView" => "strix.interface.tui.live_view",
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    };
    py.import(module)?.getattr(name)
}

#[pymodule(gil_used = true)]
fn tui(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let name = "strix.interface.tui.sidecar";
    let sidecar = PyModule::new(py, name)?;
    transport::register(&sidecar)?;
    output::register(&sidecar)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(name, &sidecar)?;
    m.add("sidecar", sidecar)?;
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    m.setattr("__all__", PyList::new(m.py(), ["TuiLiveView"])?)
}

#[test]
fn lazy_exports() -> PyResult<()> {
    Python::attach(|py| {
        let modules = py.import("sys")?.getattr("modules")?;
        let m = PyModule::new(py, "tui")?;
        tui(&m)?;
        assert!(m
            .getattr("unknown")
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyAttributeError>(py));
        assert!(!modules.contains("strix.interface.tui.live_view")?);
        let fixture = PyModule::new(py, "live_view")?;
        fixture.add("TuiLiveView", 42)?;
        modules.set_item("strix.interface.tui.live_view", fixture)?;
        assert_eq!(m.getattr("TuiLiveView")?.extract::<i32>()?, 42);
        modules.del_item("strix.interface.tui.live_view")?;
        Ok(())
    })
}
