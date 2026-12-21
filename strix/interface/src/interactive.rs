//! Keep importing the terminal runtime lazy. Translate only errors from
//! starting or losing the UI, preserving the original exception as the cause.
use super::*;
use pyo3::{coroutine::CancelHandle, exceptions::PyRuntimeError};
use std::{
    future::{poll_fn, Future},
    pin::pin,
    task::Poll,
};

pyo3::create_exception!(
    interactive,
    InteractiveSetupUnavailableError,
    PyRuntimeError
);
pyo3::create_exception!(interactive, InteractiveInterfaceExitedError, PyRuntimeError);
pyo3::create_exception!(
    interactive,
    GoTuiPreActivationError,
    PyRuntimeError,
    "A sidecar failure raised before the Go TUI activates."
);

fn translate(py: Python<'_>, err: PyErr, setup: &Py<PyAny>, exited: &Py<PyAny>) -> PyResult<()> {
    let mapped = if err.is_instance(py, setup.bind(py)) {
        InteractiveSetupUnavailableError::new_err(format!(
            "The interactive interface could not start: {}",
            err.value(py)
        ))
    } else if err.is_instance(py, exited.bind(py)) {
        InteractiveInterfaceExitedError::new_err(err.value(py).str()?.to_string())
    } else {
        return Err(err);
    };
    mapped.set_cause(py, Some(err));
    Err(mapped)
}

#[pyfunction]
async fn run_tui(args: Py<PyAny>, #[pyo3(cancel_handle)] mut cancel: CancelHandle) -> PyResult<()> {
    let (task, setup, exited) = Python::attach(|py| -> PyResult<_> {
        let runtime = py.import("strix.interface.tui.runtime")?;
        let setup = runtime.getattr("GoTuiPreActivationError")?;
        let exited = py
            .import("strix.interface.tui.sidecar")?
            .getattr("TuiProcessExitedError")?;
        let task = py.import("asyncio")?.call_method1(
            "create_task",
            (runtime.call_method1("run_go_tui", (args,))?,),
        )?;
        Ok((task.unbind(), setup.unbind(), exited.unbind()))
    })?;
    // Wait for terminal cleanup before returning cancellation to the caller.
    let mut completion = pin!(crate::await_sdk::wait(Python::attach(
        |py| task.clone_ref(py)
    )));
    let mut interrupted = None;
    let result = poll_fn(|cx| {
        if let Poll::Ready(reason) = cancel.poll_cancelled(cx) {
            Python::attach(|py| task.bind(py).call_method0("cancel").map(|_| ()))?;
            interrupted = Some(reason);
        }
        completion.as_mut().poll(cx)
    })
    .await;
    Python::attach(|py| {
        if let Some(reason) = interrupted {
            return Err(PyErr::from_value(reason.into_bound(py)));
        }
        match result {
            Ok(_) => Ok(()),
            Err(err) => translate(py, err, &setup, &exited),
        }
    })
}

pub(super) fn register(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let name = "strix.interface.interactive";
    let module = PyModule::new(py, name)?;
    for (key, ty) in [
        (
            "InteractiveSetupUnavailableError",
            py.get_type::<InteractiveSetupUnavailableError>(),
        ),
        (
            "InteractiveInterfaceExitedError",
            py.get_type::<InteractiveInterfaceExitedError>(),
        ),
    ] {
        ty.setattr("__module__", name)?;
        module.add(key, ty)?;
    }
    let failure = py.get_type::<GoTuiPreActivationError>();
    failure.setattr("__module__", "strix.interface.tui.runtime")?;
    module.add("GoTuiPreActivationError", failure)?;
    // A cold Go build may need to download the toolchain before handshaking.
    module.add("_GO_RUN_HANDSHAKE_TIMEOUT", 300.0)?;
    module.add_function(wrap_pyfunction!(run_tui, &module)?)?;
    module.add(
        "__all__",
        [
            "InteractiveInterfaceExitedError",
            "InteractiveSetupUnavailableError",
            "run_tui",
        ],
    )?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(name, &module)?;
    parent.add("interactive", module)
}

#[test]
fn startup_errors_retain_their_cause() -> PyResult<()> {
    Python::attach(|py| {
        let setup = py.get_type::<PyValueError>().into_any().unbind();
        let exited = py.get_type::<PyOSError>().into_any().unbind();
        let err = translate(py, PyValueError::new_err("offline"), &setup, &exited).unwrap_err();
        assert!(err.is_instance_of::<InteractiveSetupUnavailableError>(py));
        assert!(err.cause(py).unwrap().is_instance_of::<PyValueError>(py));
        assert!(
            translate(py, PyKeyboardInterrupt::new_err(()), &setup, &exited)
                .unwrap_err()
                .is_instance_of::<PyKeyboardInterrupt>(py)
        );
        Ok(())
    })
}
