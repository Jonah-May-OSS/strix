//! Drive __await__ in the consumer's task. Moving provider reads into a
//! child task breaks context variable resets and timeout attribution.
use super::*;
use pyo3::exceptions::{
    PyException, PyRuntimeError, PyStopAsyncIteration, PyStopIteration, PyTimeoutError, PyTypeError,
};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Response,
    CloseGenerator,
    Events,
    Timed,
    Subscription,
}

#[pyclass(weakref, module = "strix.config.models")]
pub(super) struct Stream {
    kind: Kind,
    owner: Object,
    input: Object,
    iterator: Option<Object>,
    guard: Option<Object>,
    deadline: Option<Object>,
    event_loop: Option<Object>,
    armed: bool,
    busy: bool,
    closed: bool,
}

impl Stream {
    fn new<'p>(
        py: Python<'p>,
        kind: Kind,
        owner: Object,
        input: Object,
    ) -> PyResult<Bound<'p, Self>> {
        Bound::new(
            py,
            Self {
                kind,
                owner,
                input,
                iterator: None,
                guard: None,
                deadline: None,
                event_loop: None,
                armed: false,
                busy: false,
                closed: false,
            },
        )
    }
    fn start(&mut self, py: Python<'_>) -> PyResult<()> {
        let input = self.input.bind(py);
        let source = match self.kind {
            Kind::CloseGenerator => {
                if !input.is_instance(&py.import("collections.abc")?.getattr("AsyncGenerator")?)? {
                    return Err(PyStopIteration::new_err(()));
                }
                input.call_method0("aclose")?
            }
            Kind::Response | Kind::Events => {
                let options = PyDict::new(py);
                options.set_item("stream", self.kind == Kind::Events)?;
                let pair = self.owner.bind(py).call_method(
                    "_prepare_response",
                    input.cast::<PyTuple>()?,
                    Some(&options),
                )?;
                self.guard = Some(pair.get_item(0)?.unbind());
                pair.get_item(1)?
            }
            Kind::Timed => {
                let module = py.import("strix.config.models")?;
                let limits = self.owner.bind(py);
                let prefix = module
                    .getattr("request_log")?
                    .getattr("CANCEL_REASON_PREFIX")?;
                self.deadline = Some(
                    module
                        .getattr("config")?
                        .call_method1(
                            "StreamDeadline",
                            (
                                limits.get_item(0)?,
                                limits.get_item(1)?,
                                limits.get_item(2)?,
                                prefix,
                            ),
                        )?
                        .unbind(),
                );
                input.clone()
            }
            Kind::Subscription => {
                self.event_loop = py
                    .import("asyncio")?
                    .call_method0("get_running_loop")
                    .ok()
                    .map(Bound::unbind);
                input.clone()
            }
        };
        self.iterator = Some(
            if matches!(self.kind, Kind::Response | Kind::CloseGenerator) {
                source
            } else {
                source.call_method0("__aiter__")?
            }
            .unbind(),
        );
        Ok(())
    }

    fn next_op(&mut self, py: Python<'_>) -> PyResult<Object> {
        if self.iterator.is_none() {
            self.start(py)?;
        }
        if let Some(timer) = &self.deadline {
            timer.call_method0(py, "__enter__")?;
            self.armed = true;
        }
        let iter = self.iterator.as_ref().unwrap().bind(py);
        let awaitable = if matches!(self.kind, Kind::Response | Kind::CloseGenerator) {
            iter.clone()
        } else {
            iter.call_method0("__anext__")?
        };
        Ok(awaitable.call_method0("__await__")?.unbind())
    }
    fn disarm(&mut self, py: Python<'_>, error: Option<&PyErr>) -> PyResult<()> {
        if std::mem::take(&mut self.armed) {
            let exc = error.map(|e| e.value(py));
            self.deadline.as_ref().unwrap().call_method1(
                py,
                "__exit__",
                (py.None(), exc, py.None()),
            )?;
        }
        Ok(())
    }
    fn cleanup(&mut self, py: Python<'_>, err: &PyErr) -> PyResult<Option<Object>> {
        self.closed = true;
        self.iterator = None;
        let source = std::mem::replace(&mut self.input, py.None());
        let close = match self.kind {
            Kind::Subscription => {
                self.event_loop = None;
                self.owner.call_method1(py, "_aclose", (&source,))?
            }
            Kind::Timed if err.is_instance_of::<PyTimeoutError>(py) => {
                let m = py.import("strix.config.models")?;
                m.call_method1("_aclose", (&source,))?.unbind()
            }
            Kind::Events if err.is_instance_of::<PyStopAsyncIteration>(py) => {
                if let Some(guard) = self.guard.take() {
                    guard.call_method0(py, "complete")?;
                }
                return Ok(None);
            }
            _ => return Ok(None),
        };
        Ok(Some(close.call_method0(py, "__await__")?))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // An abandoned subscription still owns its HTTP stream. Schedule
        // cleanup on the loop where iteration began, even if GC runs elsewhere.
        if let Some(event_loop) = self.event_loop.take() {
            Python::try_attach(|py| {
                let schedule = || -> PyResult<()> {
                    let event_loop = event_loop.bind(py);
                    if !event_loop.call_method0("is_closed")?.is_truthy()? {
                        let close = self.owner.call_method1(py, "_aclose", (&self.input,))?;
                        event_loop.call_method1(
                            "call_soon_threadsafe",
                            (event_loop.getattr("create_task")?, close),
                        )?;
                    }
                    Ok(())
                };
                if let Err(e) = schedule() {
                    e.write_unraisable(py, None);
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
        if !value.is_none() && slf.borrow().iterator.is_none() {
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
        Step::new(slf, Action::Raise(exc.clone().unbind()))
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.owner)?;
        visit.call(&self.input)?;
        visit.call(&self.iterator)?;
        visit.call(&self.guard)?;
        visit.call(&self.deadline)?;
        visit.call(&self.event_loop)
    }
}

enum Action {
    Next,
    Close,
    Raise(Object),
}
#[pyclass(module = "strix.config.models")]
pub(super) struct Step {
    stream: Py<Stream>,
    action: Action,
    delegate: Option<Object>,
    closing: Option<Object>,
    done: bool,
}

fn advance(op: &Obj<'_>, value: &Obj<'_>, raised: Option<&Bound<'_, PyTuple>>) -> PyResult<Object> {
    match raised {
        Some(args) => op.call_method1("throw", args),
        None if value.is_none() => op.py().import("builtins")?.call_method1("next", (op,)),
        None => op.call_method1("send", (value,)),
    }
    .map(Bound::unbind)
}

impl Step {
    fn new<'p>(stream: &Bound<'p, Stream>, action: Action) -> PyResult<Bound<'p, Self>> {
        Bound::new(
            stream.py(),
            Self {
                stream: stream.clone().unbind(),
                action,
                delegate: None,
                closing: None,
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
        let stream = self.stream.clone_ref(py);
        let mut state = stream.try_borrow_mut(py)?;
        if self.delegate.is_none() && state.busy {
            return Err(PyRuntimeError::new_err(
                "asynchronous generator is already running",
            ));
        }
        if state.kind == Kind::Subscription
            && state.iterator.is_none()
            && !state.closed
            && matches!(self.action, Action::Next)
        {
            // Let asyncio.shutdown_asyncgens close a still-referenced stream
            // before its loop exits. Drop handles consumers that release it earlier.
            let hook = py
                .import("sys")?
                .call_method0("get_asyncgen_hooks")?
                .getattr("firstiter")?;
            if !hook.is_none() {
                hook.call1((&stream,))?;
            }
        }
        state.busy = true;
        let result = self.poll(&mut state, py, value, raised);
        if result.is_err() {
            self.done = true;
            self.delegate = None;
            state.busy = false;
        }
        result
    }

    /// A yielded object goes straight back to asyncio. StopIteration holds
    /// one return value, while StopAsyncIteration ends the source. A
    /// filtered event or asynchronous cleanup can require another poll
    /// before the caller receives a result.
    fn poll(
        &mut self,
        state: &mut Stream,
        py: Python<'_>,
        value: &Obj<'_>,
        raised: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        let none = py.None().into_bound(py);
        let mut sent = value;
        let mut thrown = raised;
        loop {
            let result = if let Some(delegate) = &self.delegate {
                advance(delegate.bind(py), sent, thrown)
            } else if state.closed {
                return Err(match self.action {
                    Action::Next => PyStopAsyncIteration::new_err(()),
                    _ => PyStopIteration::new_err(()),
                });
            } else if let Some(args) = thrown {
                Err(PyErr::from_value(args.get_item(0)?))
            } else {
                match &self.action {
                    Action::Next => state
                        .next_op(py)
                        .and_then(|op| advance(self.delegate.insert(op).bind(py), sent, None)),
                    Action::Close => {
                        state.closed = true;
                        if state.iterator.is_none() {
                            return Err(PyStopIteration::new_err(()));
                        }
                        Err(PyStopIteration::new_err(()))
                    }
                    Action::Raise(e) => Err(PyErr::from_value(e.bind(py).clone())),
                }
            };
            let mut err = match result {
                Ok(yielded) => return Ok(yielded),
                Err(e) => e,
            };
            let delegated = self.delegate.take().is_some();
            if let Some(reason) = self.closing.take() {
                if !err.is_instance_of::<PyStopIteration>(py) {
                    return Err(err);
                }
                if state.kind == Kind::Timed {
                    py.import("strix.config.models")?
                        .getattr("logger")?
                        .call_method1("warning", ("%s; abandoning the turn", &reason))?;
                }
                return Err(PyErr::from_value(reason.into_bound(py)));
            }
            sent = &none;
            thrown = None;
            if state.kind == Kind::CloseGenerator {
                state.closed = true;
                // Only suppress ordinary cleanup failures. External
                // cancellation must still reach the consumer.
                return Err(if err.is_instance_of::<PyException>(py) {
                    PyStopIteration::new_err(())
                } else {
                    err
                });
            }
            let returned = delegated && err.is_instance_of::<PyStopIteration>(py);
            if let Err(timeout) = state.disarm(py, (!returned).then_some(&err)) {
                err = timeout;
            }
            if returned && err.is_instance_of::<PyStopIteration>(py) {
                let event = err.value(py).getattr("value")?;
                match state.kind {
                    Kind::Events => {
                        match state
                            .guard
                            .as_ref()
                            .unwrap()
                            .call_method1(py, "event", (event,))
                        {
                            Ok(item) if item.is_none(py) => continue,
                            Ok(item) => return Err(PyStopIteration::new_err((item,))),
                            Err(e) => err = e,
                        }
                    }
                    Kind::Response => {
                        state.closed = true;
                        let output =
                            state
                                .guard
                                .as_ref()
                                .unwrap()
                                .call_method1(py, "finish", (event,))?;
                        return Err(PyStopIteration::new_err((output,)));
                    }
                    _ => return Err(err),
                }
            }
            // A provider raising StopIteration synchronously is broken.
            // Never mistake that exception for a successfully awaited value.
            if err.is_instance_of::<PyStopIteration>(py) && !matches!(self.action, Action::Close) {
                let invalid = PyRuntimeError::new_err("coroutine raised StopIteration");
                invalid.set_cause(py, Some(err));
                err = invalid;
            }
            if state.kind == Kind::Subscription
                && err.is_instance_of::<PyException>(py)
                && !err.is_instance_of::<PyStopAsyncIteration>(py)
                && !matches!(self.action, Action::Close)
            {
                match state
                    .owner
                    .bind(py)
                    .call_method1("_as_guardrail", (err.value(py),))
                {
                    Ok(mapped) if !mapped.is_none() && !mapped.is(err.value(py)) => {
                        let failure = PyErr::from_value(mapped);
                        failure.set_cause(py, Some(err));
                        err = failure;
                    }
                    Err(e) => err = e,
                    _ => {}
                }
            }
            if let Some(close) = state.cleanup(py, &err)? {
                self.closing = Some(err.into_value(py).into_any());
                self.delegate = Some(close);
            } else {
                return Err(err);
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
        if let Some(delegate) = self.delegate.take() {
            let result = delegate.call_method0(py, "close");
            let mut state = self.stream.try_borrow_mut(py)?;
            state.busy = false;
            state.closed = true;
            state.disarm(py, None)?;
            result?;
        }
        Ok(())
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.stream)?;
        if let Action::Raise(err) = &self.action {
            visit.call(err)?;
        }
        visit.call(&self.closing)?;
        visit.call(&self.delegate)
    }
}

#[pyfunction(signature=(owner,*args))]
pub(super) fn response<'p>(
    owner: &Obj<'p>,
    args: &Bound<'p, PyTuple>,
) -> PyResult<Bound<'p, Step>> {
    let stream = Stream::new(
        owner.py(),
        Kind::Response,
        owner.clone().unbind(),
        args.clone().into_any().unbind(),
    )?;
    Step::new(&stream, Action::Next)
}
#[pyfunction(signature=(owner,*args))]
pub(super) fn events<'p>(
    owner: &Obj<'p>,
    args: &Bound<'p, PyTuple>,
) -> PyResult<Bound<'p, Stream>> {
    Stream::new(
        owner.py(),
        Kind::Events,
        owner.clone().unbind(),
        args.clone().into_any().unbind(),
    )
}
#[pyfunction]
pub(super) fn guarded<'p>(owner: &Obj<'p>, events: &Obj<'p>) -> PyResult<Bound<'p, Stream>> {
    Stream::new(
        owner.py(),
        Kind::Subscription,
        owner.clone().unbind(),
        events.clone().unbind(),
    )
}
#[pyfunction(signature=(stream,*,idle=None,first_event=None,total=None))]
pub(super) fn _with_timeouts<'p>(
    stream: &Obj<'p>,
    idle: Option<f64>,
    first_event: Option<f64>,
    total: Option<f64>,
) -> PyResult<Bound<'p, Stream>> {
    let py = stream.py();
    let limits = (first_event, idle, total)
        .into_pyobject(py)?
        .into_any()
        .unbind();
    Stream::new(py, Kind::Timed, limits, stream.clone().unbind())
}
#[pyfunction]
pub(super) fn _aclose<'p>(stream: &Obj<'p>) -> PyResult<Bound<'p, Step>> {
    let py = stream.py();
    let state = Stream::new(py, Kind::CloseGenerator, py.None(), stream.clone().unbind())?;
    Step::new(&state, Action::Next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_is_lazy_and_only_finishes_once() -> PyResult<()> {
        Python::attach(|py| {
            let mocks = py.import("unittest.mock")?;
            let owner = mocks.call_method0("Mock")?;
            let guard = mocks.call_method0("Mock")?;
            let prepare = owner.getattr("_prepare_response")?;
            let op = py.import("asyncio")?.call_method1("sleep", (0, "reply"))?;
            prepare.setattr("return_value", (&guard, op))?;
            let step = response(&owner, &PyTuple::empty(py))?;
            prepare.call_method0("assert_not_called")?;
            assert!(step.call_method0("__next__")?.is_none());
            let finish = guard.getattr("finish")?;
            finish.call_method0("assert_not_called")?;
            let result = step.call_method1("send", (py.None(),)).unwrap_err();
            assert!(result.is_instance_of::<PyStopIteration>(py));
            assert!(result
                .value(py)
                .getattr("value")?
                .is(finish.getattr("return_value")?));
            assert!(step
                .call_method0("__next__")
                .unwrap_err()
                .is_instance_of::<PyRuntimeError>(py));
            finish.call_method1("assert_called_once_with", ("reply",))?;
            Ok(())
        })
    }

    #[test]
    fn filtering_and_exhaustion_use_one_guard() -> PyResult<()> {
        Python::attach(|py| {
            let mocks = py.import("unittest.mock")?;
            let owner = mocks.call_method0("Mock")?;
            let guard = mocks.call_method0("Mock")?;
            let source = mocks.call_method0("MagicMock")?;
            source
                .getattr("__aiter__")?
                .setattr("return_value", ("ignored", "kept"))?;
            guard
                .getattr("event")?
                .setattr("side_effect", (py.None(), "accepted"))?;
            owner
                .getattr("_prepare_response")?
                .setattr("return_value", (&guard, source))?;
            let stream = events(&owner, &PyTuple::empty(py))?;
            let next = || stream.call_method0("__anext__")?.call_method0("__next__");
            let event = next().unwrap_err();
            assert!(event.is_instance_of::<PyStopIteration>(py));
            assert!(event.value(py).getattr("value")?.eq("accepted")?);
            assert!(next()
                .unwrap_err()
                .is_instance_of::<PyStopAsyncIteration>(py));
            assert!(next()
                .unwrap_err()
                .is_instance_of::<PyStopAsyncIteration>(py));
            guard
                .getattr("complete")?
                .call_method0("assert_called_once_with")?;
            Ok(())
        })
    }

    #[test]
    fn subscription_closes_before_propagating_rejection() -> PyResult<()> {
        Python::attach(|py| {
            let mocks = py.import("unittest.mock")?;
            let owner = mocks.call_method0("Mock")?;
            let source = mocks.call_method0("MagicMock")?;
            let failure = pyo3::exceptions::PyValueError::new_err("bad response");
            source
                .getattr("__aiter__")?
                .setattr("side_effect", failure.value(py))?;
            let rejected = PyRuntimeError::new_err("rejected");
            owner
                .getattr("_as_guardrail")?
                .setattr("return_value", rejected.value(py))?;
            let close = owner.getattr("_aclose")?;
            close.setattr(
                "return_value",
                py.import("asyncio")?.call_method1("sleep", (0,))?,
            )?;
            let stream = guarded(&owner, &source)?;
            let step = stream.call_method0("__anext__")?;
            assert!(step.call_method0("__next__")?.is_none());
            let err = step.call_method0("__next__").unwrap_err();
            assert!(err.value(py).is(rejected.value(py)));
            assert!(err.value(py).getattr("__cause__")?.is(failure.value(py)));
            close.call_method1("assert_called_once_with", (source,))?;
            Ok(())
        })
    }
}
