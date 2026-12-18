//! Finalize CPython in an isolated child, including late object finalizers.
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::process::Command;

fn shutdown(py: Python<'_>) -> PyResult<()> {
    py.import("strix.telemetry.logging")?
        .call_method0("setup_console_logging")?;
    let modules = py.import("sys")?.getattr("modules")?;
    assert!(!modules.contains("strix.interface.viewer.native")?);
    let builtin = py.import("builtins")?;
    let methods = PyDict::new(py);
    // PyCFunction raises on finalization. Keep one object alive until exit.
    let fail = pyo3::types::PyCFunction::new_closure(
        py,
        None,
        None,
        |_: &Bound<'_, PyTuple>, _: Option<&Bound<'_, PyDict>>| -> PyResult<()> {
            Err(pyo3::exceptions::PyValueError::new_err("closed file"))
        },
    )?;
    methods.set_item("__del__", fail)?;
    let leaky = builtin.call_method1("type", ("Leaky", PyTuple::empty(py), methods))?;
    leaky.call0()?;
    py.import("__main__")?.setattr("keep", leaky.call0()?)?;
    let opts = PyDict::new(py);
    opts.set_item("preload_content", false)?;
    opts.set_item("body", py.import("io")?.call_method0("BytesIO")?)?;
    let resp = py
        .import("urllib3.response")?
        .call_method("HTTPResponse", (), Some(&opts))?;
    resp.getattr("_fp")?.call_method0("close")?;
    Ok(())
}

#[test]
fn silent_shutdown() {
    const CHILD: &str = "STRIX_TEST_TELEMETRY_EXIT";
    if std::env::var_os(CHILD).is_some() {
        // SAFETY: this executable has one test. Only this child initializes
        // Python, no Python handles escape the closure or survive finalization.
        unsafe {
            pyo3::with_embedded_python_interpreter(|py| {
                if let Err(err) = shutdown(py) {
                    err.print(py);
                    panic!("shutdown probe failed");
                }
            });
        }
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .env(CHILD, "1")
        .env("STRIX_DEBUG", "")
        .env_remove("USERPROFILE")
        .env_remove("HOMEDRIVE")
        .env_remove("HOMEPATH")
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
