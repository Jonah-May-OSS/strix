//! Controller callbacks for the terminal and the authenticated local viewer.
use super::display::DisplayState;
use super::*;
use pyo3::exceptions::PyRuntimeError;

type Owner = Py<DisplayState>;
pub(super) type Object = Py<PyAny>;

// Do not accept arbitrary method names from a client.
pub(super) fn handler(command: &str) -> PyResult<&'static str> {
    match command {
        "setup.add_target" => Ok("_add_target"),
        "setup.set_instruction" => Ok("_set_instruction"),
        "setup.start" => Ok("_start"),
        "setup.confirm_mount" => Ok("_confirm_mount"),
        "agent.send_message" => Ok("_send_message"),
        "approval.decide" => Ok("_decide_approval"),
        "agent.stop" => Ok("_stop_agent"),
        "viewer.open" => Ok("_open_viewer"),
        "app.quit" => Ok("_quit"),
        _ => Err(PyValueError::new_err(format!("Unknown command: {command}"))),
    }
}

/// Own an entered Python context until success, error or cancellation.
/// Dropping an unfinished callback must never publish a successful transition.
pub(super) struct Activity(pub(super) Option<Object>);
impl Activity {
    pub(super) fn finish(&mut self, py: Python<'_>, error: Option<&PyErr>) -> PyResult<()> {
        if let Some(cm) = self.0.take() {
            cm.call_method1(
                py,
                "__exit__",
                (
                    error.map(|e| e.get_type(py)),
                    error.map(|e| e.value(py)),
                    error.and_then(|e| e.traceback(py)),
                ),
            )?;
        }
        Ok(())
    }
}
impl Drop for Activity {
    fn drop(&mut self) {
        if self.0.is_some() {
            Python::try_attach(|py| {
                let cancelled = pyo3::exceptions::PyGeneratorExit::new_err(());
                if let Err(e) = self.finish(py, Some(&cancelled)) {
                    e.write_unraisable(py, None);
                }
            });
        }
    }
}

use pyo3::{exceptions::PyStopIteration, types::PyTuple};

// Forward directly to the active __await__ iterator. A separate asyncio
// task would release terminal resources before cancellation unwinds.
pub(super) fn poll<'py>(
    delegate: &Obj<'py>,
    value: &Obj<'_>,
    exception: Option<&Bound<'_, PyTuple>>,
) -> PyResult<Object> {
    match exception {
        Some(args) => delegate.call_method1("throw", args),
        None if value.is_none() => delegate.call_method0("__next__"),
        None => delegate.call_method1("send", (value,)),
    }
    .map(Bound::unbind)
}

pub(super) enum Event {
    Handle(String),
    Start,
    Confirm,
    Callback { verification: bool },
    Started,
    Confirmed(bool),
}

/// Delegate in the caller's asyncio task. In particular, cancellation must
/// unwind the callback before releasing the busy flag or notifying the UI.
#[pyclass(module = "strix.interface.tui.backend")]
pub(super) struct UiCall {
    owner: Owner,
    event: Event,
    payload: Option<Object>,
    delegate: Option<Object>,
    activity: Activity,
    done: bool,
}
impl UiCall {
    pub(super) fn new(owner: Owner, event: Event, payload: Option<Object>) -> Self {
        Self {
            owner,
            event,
            payload,
            delegate: None,
            activity: Activity(None),
            done: false,
        }
    }
    fn begin(&mut self, py: Python<'_>) -> PyResult<Object> {
        let owner = self.owner.bind(py);
        let op = match &self.event {
            Event::Handle(command) => {
                owner.call_method1(handler(command)?, (self.payload.take(),))?
            }
            Event::Start => {
                owner.call_method1("_validate_setup", (self.payload.take(),))?;
                owner.call_method0("_verify_model")?
            }
            Event::Confirm => {
                let approved = owner
                    .call_method1("_record_mount_consent", (self.payload.take(),))?
                    .extract()?;
                self.event = Event::Confirmed(approved);
                owner.call_method0("_begin_scan")?
            }
            Event::Callback { verification } => {
                let callback = owner.getattr(if *verification {
                    "_on_verify"
                } else {
                    "_on_start"
                })?;
                if callback.is_none() {
                    return Err(if *verification {
                        PyStopIteration::new_err(())
                    } else {
                        PyRuntimeError::new_err("Scan start is unavailable")
                    });
                }
                let cm = owner.call_method(
                    "_setup_activity",
                    (),
                    Some(&kw!(py,"verification"=>*verification)),
                )?;
                cm.call_method0("__enter__")?;
                self.activity.0 = Some(cm.unbind());
                callback.call0()?
            }
            Event::Started | Event::Confirmed(_) => owner.call_method0("_begin_scan")?,
        };
        Ok(op.call_method0("__await__")?.unbind())
    }
    fn resume(
        &mut self,
        py: Python<'_>,
        value: &Obj<'_>,
        exception: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        if self.done {
            return Err(PyRuntimeError::new_err(
                "cannot reuse already awaited coroutine",
            ));
        }
        let result = self.advance(py, value, exception);
        if let Err(e) = &result {
            self.done = true;
            self.delegate = None;
            self.activity.finish(py, Some(e))?;
        }
        result
    }
    fn advance(
        &mut self,
        py: Python<'_>,
        value: &Obj<'_>,
        exception: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        if self.delegate.is_none() {
            if let Some(args) = exception {
                return Err(PyErr::from_value(args.get_item(0)?));
            }
            self.delegate = Some(self.begin(py)?);
        }
        let step = poll(self.delegate.as_ref().unwrap().bind(py), value, exception);
        let stop = match step {
            Err(e) if e.is_instance_of::<PyStopIteration>(py) => e,
            other => return other,
        };
        let owner = self.owner.bind(py);
        match self.event {
            Event::Handle(_) => {
                owner.call_method0("notify_changed")?;
                Err(stop)
            }
            Event::Callback { .. } => {
                self.activity.finish(py, None)?;
                Err(PyStopIteration::new_err(()))
            }
            Event::Start if owner.getattr("targets")?.is_truthy()? => {
                self.event = Event::Started;
                self.delegate = Some(self.begin(py)?);
                self.advance(py, py.None().bind(py), None)
            }
            Event::Start | Event::Started => {
                if matches!(self.event, Event::Start) {
                    // A bare workspace requires a separate consent event.
                    let cwd = py.import("pathlib")?.getattr("Path")?.call_method0("cwd")?;
                    owner.call_method1("_request_mount_consent", (cwd.str()?,))?;
                }
                Err(PyStopIteration::new_err(
                    (kw!(py,"started"=>true).unbind(),),
                ))
            }
            Event::Confirmed(approved) => Err(PyStopIteration::new_err((
                kw!(py,"approved"=>approved).unbind(),
            ))),
            Event::Confirm => unreachable!(),
        }
    }
}
#[pymethods]
impl UiCall {
    fn __await__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Option<Object>> {
        self.resume(py, py.None().bind(py), None).map(Some)
    }
    fn send(&mut self, value: &Obj<'_>) -> PyResult<Object> {
        self.resume(value.py(), value, None)
    }
    #[pyo3(signature=(*args))]
    fn throw(&mut self, args: &Bound<'_, PyTuple>) -> PyResult<Object> {
        self.resume(args.py(), args.py().None().bind(args.py()), Some(args))
    }
    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        self.done = true;
        let result = self
            .delegate
            .take()
            .map(|d| d.call_method0(py, "close"))
            .transpose();
        self.activity
            .finish(py, Some(&pyo3::exceptions::PyGeneratorExit::new_err(())))?;
        result.map(|_| ())
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.owner)?;
        visit.call(&self.delegate)?;
        visit.call(&self.payload)?;
        visit.call(&self.activity.0)
    }
}

#[test]
fn private_or_unrecognized_ui_commands_are_rejected() {
    assert_eq!(handler("setup.confirm_mount").unwrap(), "_confirm_mount");
    for name in [
        "_begin_scan",
        "_record_mount_consent",
        "setup.start ",
        "__class__",
    ] {
        assert!(handler(name).is_err());
    }
}

#[test]
fn cancellation_reaches_the_callback_before_setup_is_released() -> PyResult<()> {
    Python::attach(|py| {
        let base = py.get_type::<DisplayState>();
        let owner = base
            .get_type()
            .call1(("Controller", (&base,), PyDict::new(py)))?
            .call0()?;
        let mock = py.import("unittest.mock")?.getattr("MagicMock")?;
        let callback = mock.call0()?;
        let iterator = mock.call0()?;
        let awaitable = py.import("types")?.call_method0("SimpleNamespace")?;
        let start = mock.call0()?;
        start.setattr("return_value", &iterator)?;
        awaitable.setattr("__await__", start)?;
        callback.setattr("return_value", awaitable)?;
        let cancel = py.import("asyncio")?.call_method0("CancelledError")?;
        iterator.getattr("throw")?.setattr("side_effect", &cancel)?;
        owner.setattr("_on_verify", callback)?;
        owner.setattr("_start_in_progress", false)?;
        owner.setattr("_validate_setup", mock.call0()?)?;
        let notify = mock.call0()?;
        owner.setattr("notify_changed", &notify)?;
        let task = owner.call_method1("handle", ("setup.start", PyDict::new(py)))?;
        task.call_method0("__next__")?;
        assert!(owner.getattr("_start_in_progress")?.is_truthy()?);
        let error = task.call_method1("throw", (&cancel,)).unwrap_err();
        assert!(error.value(py).is(&cancel));
        iterator
            .getattr("throw")?
            .call_method1("assert_called_once_with", (&cancel,))?;
        assert!(!owner.getattr("_start_in_progress")?.is_truthy()?);
        notify.call_method0("assert_not_called")?;
        Ok(())
    })
}
