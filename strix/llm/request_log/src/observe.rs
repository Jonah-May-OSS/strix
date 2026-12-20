//! Drive the wrapped awaitable in the caller's task. A separate task would
//! change ContextVar ownership and could separate reply headers from a request.
use super::*;
use pyo3::class::gc::{PyTraverseError, PyVisit};
use pyo3::exceptions::{
    PyGeneratorExit, PyRuntimeError, PyStopAsyncIteration, PyStopIteration, PyTypeError,
};

// A replay uses the same await protocol but leaves accounting to the inner
// model. Creating a second attempt here would double-charge the request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    LoggedResponse,
    LoggedStream,
    Direct,
    Replay,
}

struct Pending {
    model: Object,
    args: Py<PyTuple>,
    kwargs: Py<PyDict>,
}
#[pyclass(module = "strix.llm.request_log")]
struct Stream {
    pending: Option<Pending>,
    attempt: Option<Object>,
    iterator: Option<Object>,
    mode: Mode,
    busy: bool,
    replay_model: Option<Object>,
}

pub(super) fn request<'p>(
    model: &Obj<'p>,
    args: Bound<'p, PyTuple>,
    kwargs: Bound<'p, PyDict>,
    mode: Mode,
) -> PyResult<Obj<'p>> {
    let py = model.py();
    let stream = Bound::new(
        py,
        Stream {
            pending: Some(Pending {
                model: model.clone().unbind(),
                args: args.unbind(),
                kwargs: kwargs.unbind(),
            }),
            attempt: None,
            iterator: None,
            mode,
            busy: false,
            replay_model: None,
        },
    )?;
    if matches!(mode, Mode::LoggedStream | Mode::Replay) {
        Ok(stream.into_any())
    } else {
        Ok(Step::new(&stream, Action::Next)?.into_any())
    }
}

impl Stream {
    fn start(&mut self, py: Python<'_>, pending: Pending) -> PyResult<()> {
        let args = pending.args.bind(py);
        let kwargs = pending.kwargs.bind(py);
        let model = pending.model.bind(py);
        if matches!(self.mode, Mode::Direct | Mode::Replay) {
            let inner = model.getattr("_inner")?;
            self.iterator = Some(
                inner
                    .call_method("get_response", args, Some(kwargs))?
                    .unbind(),
            );
            if self.mode == Mode::Replay {
                self.replay_model = Some(inner.unbind());
            }
            return Ok(());
        }
        let fields = PyTuple::new(
            py,
            [
                args.get_item(0)?,
                args.get_item(1)?,
                args.get_item(2)?,
                args.get_item(3)?,
                kwargs.as_any().get_item("previous_response_id")?,
                kwargs.as_any().get_item("conversation_id")?,
            ],
        )?;
        let opts = PyDict::new(py);
        opts.set_item("streaming", self.mode == Mode::LoggedStream)?;
        let attempt = py.import("strix.telemetry.diagnostics")?.call_method(
            "_RequestAttempt",
            (model, fields),
            Some(&opts),
        )?;
        attempt.call_method0("__enter__")?;
        self.attempt = Some(attempt.unbind());
        let name = if self.mode == Mode::LoggedStream {
            "stream_response"
        } else {
            "get_response"
        };
        let operation = model
            .getattr("_inner")?
            .call_method(name, args, Some(kwargs))?;
        let iterator = if self.mode == Mode::LoggedStream {
            py.import("builtins")?.call_method1("aiter", (operation,))?
        } else {
            operation
        };
        self.iterator = Some(iterator.unbind());
        Ok(())
    }

    fn begin(&mut self, py: Python<'_>) -> PyResult<Object> {
        if let Some(pending) = self.pending.take() {
            self.start(py, pending)?;
        }
        let Some(iterator) = self.iterator.as_ref() else {
            return Err(PyStopAsyncIteration::new_err(()));
        };
        let op = if self.mode == Mode::LoggedStream {
            iterator.bind(py).call_method0("__anext__")?
        } else {
            iterator.bind(py).clone()
        };
        Ok(op.call_method0("__await__")?.unbind())
    }

    fn finish(
        &mut self,
        py: Python<'_>,
        response: Option<&Obj<'_>>,
        error: Option<&PyErr>,
    ) -> PyResult<()> {
        self.pending = None;
        self.replay_model = None;
        self.iterator = None;
        let Some(attempt) = self.attempt.take() else {
            return Ok(());
        };
        let attempt = attempt.bind(py);
        if let Some(error) = error {
            attempt.call_method1(
                "__exit__",
                (error.get_type(py), error.value(py), error.traceback(py)),
            )?;
        } else {
            attempt.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
            let kw = PyDict::new(py);
            kw.set_item("response", response)?;
            attempt.call_method("finish", (), Some(&kw))?;
        }
        Ok(())
    }

    fn settled(&mut self, py: Python<'_>, error: &PyErr) -> PyResult<()> {
        if error.is_instance_of::<PyStopIteration>(py) {
            let output = error.value(py).getattr("value")?;
            if let Some(inner) = self.replay_model.take() {
                self.finish(py, None, None)?;
                let label = py
                    .import("builtins")?
                    .call_method1("getattr", (inner, "model", py.None()))?;
                let event = py
                    .import("strix.config.models")?
                    .call_method1("_completed_stream_event", (output, label))?;
                return Err(PyStopIteration::new_err((event.unbind(),)));
            }
            if self.mode == Mode::LoggedStream {
                if let Some(attempt) = &self.attempt {
                    if let Err(err) = attempt.bind(py).call_method1("observe", (output,)) {
                        self.finish(py, None, Some(&err))?;
                        return Err(err);
                    }
                }
                return Ok(());
            }
            return self.finish(py, Some(&output), None);
        }
        if self.mode == Mode::LoggedStream && error.is_instance_of::<PyStopAsyncIteration>(py) {
            return self.finish(py, None, None);
        }
        self.finish(py, None, Some(error))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.attempt.is_some() {
            Python::try_attach(|py| {
                if let Err(err) = self.finish(py, None, Some(&PyGeneratorExit::new_err(()))) {
                    err.write_unraisable(py, None);
                }
            });
        }
    }
}

#[pymethods]
impl Stream {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __anext__<'p>(slf: &Bound<'p, Self>) -> PyResult<Option<Bound<'p, Step>>> {
        Step::new(slf, Action::Next).map(Some)
    }
    fn asend<'p>(slf: &Bound<'p, Self>, value: &Obj<'_>) -> PyResult<Bound<'p, Step>> {
        if slf.borrow().pending.is_some() && !value.is_none() {
            return Err(PyTypeError::new_err(
                "cannot send a non-None value to a just-started async generator",
            ));
        }
        Step::new(slf, Action::Next)
    }
    fn aclose<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, Step>> {
        Step::new(slf, Action::Close)
    }
    fn athrow<'p>(slf: &Bound<'p, Self>, exc: &Obj<'_>) -> PyResult<Bound<'p, Step>> {
        Step::new(slf, Action::Raise(PyErr::from_value(exc.clone())))
    }
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Some(p) = &self.pending {
            visit.call(&p.model)?;
            visit.call(&p.args)?;
            visit.call(&p.kwargs)?;
        }
        visit.call(&self.replay_model)?;
        visit.call(&self.iterator)?;
        visit.call(&self.attempt)
    }
    fn __clear__(&mut self) {
        self.pending = None;
        self.replay_model = None;
        self.iterator = None;
        self.attempt = None;
    }
}

enum Action {
    Next,
    Close,
    Raise(PyErr),
}

#[pyclass(module = "strix.llm.request_log")]
struct Step {
    stream: Py<Stream>,
    action: Action,
    delegate: Option<Object>,
    done: bool,
}

impl Step {
    fn new<'p>(stream: &Bound<'p, Stream>, action: Action) -> PyResult<Bound<'p, Self>> {
        Bound::new(
            stream.py(),
            Self {
                stream: stream.clone().unbind(),
                action,
                delegate: None,
                done: false,
            },
        )
    }

    fn resume(
        &mut self,
        py: Python<'_>,
        value: &Obj<'_>,
        raised: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        if self.done {
            return Err(PyRuntimeError::new_err(
                "cannot reuse already awaited coroutine",
            ));
        }
        let mut state = self.stream.try_borrow_mut(py)?;
        let op = if let Some(delegate) = &self.delegate {
            delegate.bind(py)
        } else {
            if state.busy {
                return Err(PyRuntimeError::new_err(
                    "asynchronous generator is already running",
                ));
            }
            match &self.action {
                Action::Close => {
                    self.done = true;
                    state.finish(py, None, Some(&PyGeneratorExit::new_err(())))?;
                    return Err(PyStopIteration::new_err(()));
                }
                Action::Raise(err) => {
                    self.done = true;
                    state.finish(py, None, Some(err))?;
                    return Err(err.clone_ref(py));
                }
                Action::Next => {}
            }
            if let Some(args) = raised {
                self.done = true;
                let err = PyErr::from_value(args.get_item(0)?);
                state.finish(py, None, Some(&err))?;
                return Err(err);
            }
            match state.begin(py) {
                Ok(op) => {
                    state.busy = true;
                    self.delegate.insert(op).bind(py)
                }
                Err(err) => {
                    self.done = true;
                    if err.is_instance_of::<PyStopIteration>(py) {
                        // Only a delegated iterator can return an awaited value.
                        state.finish(py, None, Some(&err))?;
                        let failure = PyRuntimeError::new_err("coroutine raised StopIteration");
                        failure.set_cause(py, Some(err));
                        return Err(failure);
                    }
                    state.settled(py, &err)?;
                    return Err(err);
                }
            }
        };
        let result = match raised {
            Some(args) => op.call_method1("throw", args),
            None if value.is_none() => py.import("builtins")?.call_method1("next", (op,)),
            None => op.call_method1("send", (value,)),
        };
        match result {
            Ok(yielded) => Ok(yielded.unbind()),
            Err(err) => {
                self.delegate = None;
                self.done = true;
                state.busy = false;
                state.settled(py, &err)?;
                Err(err)
            }
        }
    }
}
#[pymethods]
impl Step {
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
        if let Some(op) = self.delegate.take() {
            let result = op.bind(py).call_method0("close");
            let mut state = self.stream.try_borrow_mut(py)?;
            state.busy = false;
            state.finish(py, None, Some(&PyGeneratorExit::new_err(())))?;
            result?;
        }
        Ok(())
    }
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.stream)?;
        visit.call(&self.delegate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // asyncio.sleep(0) yields exactly once without requiring an event loop.
    // The operation must keep the same attempt across that suspension.
    fn suspended<'p>(py: Python<'p>) -> PyResult<(Bound<'p, Step>, Obj<'p>)> {
        let operation = py
            .import("asyncio")?
            .call_method1("sleep", (0, "completed"))?;
        let attempt = py.import("unittest.mock")?.call_method0("MagicMock")?;
        let stream = Bound::new(
            py,
            Stream {
                pending: None,
                attempt: Some(attempt.clone().unbind()),
                iterator: Some(operation.unbind()),
                mode: Mode::LoggedResponse,
                busy: false,
                replay_model: None,
            },
        )?;
        let step = Step::new(&stream, Action::Next)?;
        assert!(step.call_method0("__next__")?.is_none());
        attempt
            .getattr("__exit__")?
            .call_method0("assert_not_called")?;
        Ok((step, attempt))
    }

    #[test]
    fn resumed_result_is_returned_and_recorded_once() -> PyResult<()> {
        Python::attach(|py| {
            let (step, attempt) = suspended(py)?;
            let err = step.call_method1("send", (py.None(),)).unwrap_err();
            assert!(err.is_instance_of::<PyStopIteration>(py));
            assert!(err.value(py).getattr("value")?.eq("completed")?);
            let repeat = step.call_method0("__next__").unwrap_err();
            assert!(repeat.is_instance_of::<PyRuntimeError>(py));
            let expected = PyDict::new(py);
            expected.set_item("response", "completed")?;
            attempt.getattr("finish")?.call_method(
                "assert_called_once_with",
                (),
                Some(&expected),
            )?;
            attempt
                .getattr("__exit__")?
                .call_method0("assert_called_once")?;
            Ok(())
        })
    }

    #[test]
    fn cancellation_reaches_provider_and_skips_success() -> PyResult<()> {
        Python::attach(|py| {
            let (step, attempt) = suspended(py)?;
            let cancel = py
                .import("asyncio")?
                .call_method1("CancelledError", ("interrupted",))?;
            let err = step.call_method1("throw", (&cancel,)).unwrap_err();
            assert!(err.value(py).is(&cancel));
            let exit = attempt.getattr("__exit__")?;
            exit.call_method0("assert_called_once")?;
            assert!(exit
                .getattr("call_args")?
                .getattr("args")?
                .get_item(1)?
                .is(&cancel));
            attempt
                .getattr("finish")?
                .call_method0("assert_not_called")?;
            Ok(())
        })
    }
}
