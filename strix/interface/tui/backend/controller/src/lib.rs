//! Load UI dependencies on the first controller import, keeping protocol-only
//! consumers independent of the settings and display packages.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

#[pymodule(gil_used = true)]
fn controller(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("webbrowser", py.import("webbrowser")?)?;
    for (module, name) in [
        ("strix.config", "load_settings"),
        ("strix.config.settings", "DEFAULT_MAX_TURNS"),
        ("strix.interface.tui.backend.live_view", "TuiLiveView"),
        ("strix.interface.utils", "is_subscription_run"),
    ] {
        m.add(name, py.import(module)?.getattr(name)?)?;
    }
    let abc = py.import("collections.abc")?;
    let callable = abc.getattr("Callable")?;
    let args = PyList::empty(py);
    let callback = callable.get_item((&args, abc.getattr("Awaitable")?.get_item(py.None())?))?;
    for key in ["StartCallback", "VerifyCallback", "QuitCallback"] {
        m.add(key, &callback)?;
    }
    m.add("ChangeCallback", callable.get_item((args, py.None()))?)?;
    let base = py
        .import("strix.interface.tui.backend")?
        .getattr("_ControllerState")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    attrs.set_item(
        "__doc__",
        "Own setup state and expose serializable state to interactive clients.",
    )?;
    m.add(
        "TuiController",
        base.get_type().call1(("TuiController", (&base,), attrs))?,
    )
}
