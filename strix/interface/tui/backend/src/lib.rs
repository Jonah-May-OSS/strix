#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;
#[path = "../../../../async_lock.rs"]
mod async_lock;
#[path = "../../../../await_sdk.rs"]
mod await_sdk;
mod display;
mod events;
mod frames;
mod messages;
mod projection;
mod protocol;
mod status;
mod terminal;

#[pyfunction(name = "__getattr__")]
fn live_export<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    let key = match name {
        "TuiLiveView" => "_RollingView",
        "BaseLiveView" => "TuiLiveView",
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    };
    py.import("strix.interface.tui.live_view")?.getattr(key)
}

fn register(m: &Module<'_>, name: &str, init: fn(&Module<'_>) -> PyResult<()>) -> PyResult<()> {
    let py = m.py();
    let full = format!("strix.interface.tui.backend.{name}");
    let module = PyModule::new(py, &full)?;
    init(&module)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(full, &module)?;
    m.add(name, module)
}

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    let module = match name {
        "TuiBackendServer" => "strix.interface.tui.backend.server",
        "TuiController" => "strix.interface.tui.backend.controller",
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    };
    py.import(module)?.getattr(name)
}

#[pymodule(gil_used = true)]
fn backend(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<display::DisplayState>()?;
    display::register_controller(m)?;
    m.add_class::<status::RuntimeDisplay>()?;
    m.add_class::<terminal::TerminalSession>()?;
    m.add_class::<frames::DisplayFrames>()?;
    register(m, "protocol", protocol::register)?;
    register(m, "projection", projection::register)?;
    register(m, "messages", messages::register)?;
    register(m, "live_view", |sub| {
        sub.add_function(wrap_pyfunction!(live_export, sub)?)
    })?;
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    m.setattr(
        "__all__",
        PyList::new(m.py(), ["TuiBackendServer", "TuiController"])?,
    )
}

#[test]
fn lazy_exports() -> PyResult<()> {
    Python::attach(|py| {
        let modules = py.import("sys")?.getattr("modules")?;
        let m = PyModule::new(py, "backend")?;
        backend(&m)?;
        assert!(m
            .getattr("unknown")
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyAttributeError>(py));
        assert!(!modules.contains("strix.interface.tui.backend.server")?);
        let fixture = PyModule::new(py, "server")?;
        fixture.add("TuiBackendServer", 42)?;
        modules.set_item("strix.interface.tui.backend.server", fixture)?;
        assert_eq!(m.getattr("TuiBackendServer")?.extract::<i32>()?, 42);
        modules.del_item("strix.interface.tui.backend.server")?;
        assert!(!modules.contains("strix.interface.tui.backend.controller")?);
        let fixture = PyModule::new(py, "controller")?;
        fixture.add("TuiController", 42)?;
        modules.set_item("strix.interface.tui.backend.controller", fixture)?;
        assert_eq!(m.getattr("TuiController")?.extract::<i32>()?, 42);
        modules.del_item("strix.interface.tui.backend.controller")?;
        Ok(())
    })
}
