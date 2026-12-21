//! Per-launch resources. Keep the actual awaits in the caller's asyncio
//! task so cancellation runs its finally block, including partial startup.
use super::events::{poll, Activity, Object};
use super::*;
use pyo3::{
    exceptions::{PyGeneratorExit, PyRuntimeError, PyStopIteration},
    types::PyTuple,
};

#[pyclass(name = "_TerminalSession", module = "strix.interface.tui.backend")]
pub(super) struct TerminalSession {
    process: Py<PyAny>,
    connection: Py<PyAny>,
    timeout: Py<PyAny>,
    preparation: Py<PyAny>,
    sync: Py<PyAny>,
}

#[pymethods]
impl TerminalSession {
    #[new]
    fn new(py: Python<'_>) -> Self {
        Self {
            process: py.None(),
            connection: py.None(),
            timeout: py.None(),
            preparation: py.None(),
            sync: py.None(),
        }
    }

    fn launch<'p>(&mut self, owner: &Obj<'p>, stdout: &Obj<'p>) -> PyResult<Obj<'p>> {
        if !owner
            .getattr("controller")?
            .getattr("setup_mode")?
            .is_truthy()?
        {
            owner.call_method0("init_run_state")?;
        }
        let module = owner.py().import("strix.interface.tui.runtime")?;
        let options = module.call_method1("launch_options", (owner, stdout))?;
        self.timeout = options.get_item(3)?.unbind();
        module.call_method1(
            "launch_tui_process",
            options.cast::<pyo3::types::PyTuple>()?,
        )
    }

    fn handshake<'p>(&mut self, owner: &Obj<'p>, launched: &Obj<'p>) -> PyResult<Obj<'p>> {
        let py = owner.py();
        let (process, connection) = launched.extract::<(Py<PyAny>, Py<PyAny>)>()?;
        self.process = process;
        self.connection = connection;
        let opts = kw!(py,"handshake_timeout"=>&self.timeout);
        owner
            .getattr("server")?
            .call_method("start", (&self.connection,), Some(&opts))
    }

    fn wait<'p>(&mut self, owner: &Obj<'p>) -> PyResult<Obj<'p>> {
        self.preparation = owner.call_method0("_start_preparation")?.unbind();
        self.sync = owner
            .py()
            .import("asyncio")?
            .call_method1("create_task", (owner.call_method0("sync_state")?,))?
            .unbind();
        owner.call_method1("_wait_terminal", (&self.process,))
    }

    fn failed<'p>(&self, owner: &Obj<'p>, exc: &Obj<'p>) -> PyResult<Obj<'p>> {
        owner.call_method1("_terminal_failed", (&self.process, exc))
    }

    fn close<'p>(&self, owner: &Obj<'p>) -> PyResult<Obj<'p>> {
        owner.call_method1(
            "_close_terminal",
            (&self.connection, &self.preparation, &self.sync),
        )
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Launch,
    Handshake,
    Wait,
    Failed,
    Close,
    Done,
}

/// Own stdout and all partial startup handles until asynchronous cleanup
/// returns. Even cancellation during handshake must terminate the sidecar.
#[pyclass(module = "strix.interface.tui.backend")]
pub(super) struct TerminalRun {
    owner: Object,
    session: TerminalSession,
    phase: Phase,
    output: Activity,
    delegate: Option<Object>,
    error: Option<Object>,
}

impl TerminalRun {
    pub(super) fn new(owner: &Obj<'_>) -> Self {
        Self {
            owner: owner.clone().unbind(),
            session: TerminalSession::new(owner.py()),
            phase: Phase::Launch,
            output: Activity(None),
            delegate: None,
            error: None,
        }
    }

    fn start<'p>(&mut self, py: Python<'p>) -> PyResult<Obj<'p>> {
        let stdout = py.import("sys")?.getattr("stdout")?;
        let cm = py
            .import("strix.interface.tui.runtime")?
            .call_method0("terminal_output")?;
        cm.call_method0("__enter__")?;
        self.output.0 = Some(cm.unbind());
        self.session.launch(self.owner.bind(py), &stdout)
    }

    fn next_operation<'p>(
        &mut self,
        py: Python<'p>,
        result: PyResult<Obj<'p>>,
    ) -> PyResult<Obj<'p>> {
        let owner = self.owner.bind(py);
        if let Err(e) = result {
            if self.output.0.is_none() {
                return Err(e);
            }
            self.error = Some(e.into_value(py).into_any());
            match self.phase {
                Phase::Launch | Phase::Handshake | Phase::Wait => {
                    self.phase = Phase::Failed;
                    return self
                        .session
                        .failed(owner, self.error.as_ref().unwrap().bind(py));
                }
                Phase::Failed => {}
                Phase::Close | Phase::Done => return self.finish(py),
            }
        } else {
            match self.phase {
                Phase::Launch => {
                    self.phase = Phase::Handshake;
                    return self.session.handshake(owner, &result?);
                }
                Phase::Handshake => {
                    self.phase = Phase::Wait;
                    return self.session.wait(owner);
                }
                Phase::Wait | Phase::Failed => {}
                Phase::Close | Phase::Done => return self.finish(py),
            }
        }
        self.phase = Phase::Close;
        self.session.close(owner)
    }

    fn finish<'p>(&mut self, py: Python<'p>) -> PyResult<Obj<'p>> {
        self.phase = Phase::Done;
        let error = self
            .error
            .take()
            .map(|e| PyErr::from_value(e.into_bound(py)));
        self.output.finish(py, error.as_ref())?;
        if let Some(error) = error {
            return Err(error);
        }
        // Only surface a recorded application failure after restoring output.
        let failure = self.owner.bind(py).getattr("scan_error")?;
        if !failure.is_none() {
            return Err(PyErr::from_value(failure));
        }
        Err(PyStopIteration::new_err(()))
    }

    fn resume(
        &mut self,
        py: Python<'_>,
        value: &Obj<'_>,
        exception: Option<&Bound<'_, PyTuple>>,
    ) -> PyResult<Object> {
        if matches!(self.phase, Phase::Done) {
            return Err(PyRuntimeError::new_err(
                "cannot reuse already awaited coroutine",
            ));
        }
        let mut step = if let Some(delegate) = self.delegate.take() {
            let step = poll(delegate.bind(py), value, exception).map(|v| v.into_bound(py));
            self.delegate = Some(delegate);
            step
        } else {
            if let Some(args) = exception {
                self.phase = Phase::Done;
                return Err(PyErr::from_value(args.get_item(0)?));
            }
            let op = self.start(py);
            self.enter(op)
        };
        loop {
            let result = match step {
                Ok(yielded) => return Ok(yielded.unbind()),
                Err(e) if e.is_instance_of::<PyStopIteration>(py) => e.value(py).getattr("value"),
                Err(e) => Err(e),
            };
            self.delegate = None;
            let op = self.next_operation(py, result);
            if matches!(self.phase, Phase::Done) || self.output.0.is_none() {
                self.phase = Phase::Done;
                return op.map(Bound::unbind);
            }
            step = self.enter(op);
        }
    }
    fn enter<'p>(&mut self, op: PyResult<Obj<'p>>) -> PyResult<Obj<'p>> {
        let it = op?.call_method0("__await__")?;
        self.delegate = Some(it.clone().unbind());
        it.call_method0("__next__")
    }
}

#[pymethods]
impl TerminalRun {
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
        self.phase = Phase::Done;
        let result = self
            .delegate
            .take()
            .map(|d| d.call_method0(py, "close"))
            .transpose();
        self.output
            .finish(py, Some(&PyGeneratorExit::new_err(())))?;
        result.map(|_| ())
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.owner)?;
        visit.call(&self.delegate)?;
        visit.call(&self.error)?;
        visit.call(&self.output.0)?;
        visit.call(&self.session.process)?;
        visit.call(&self.session.connection)?;
        visit.call(&self.session.timeout)?;
        visit.call(&self.session.preparation)?;
        visit.call(&self.session.sync)
    }
}

#[test]
fn failed_handshake_keeps_both_handles_for_cleanup() -> PyResult<()> {
    Python::attach(|py| {
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let owner = mock.call0()?;
        let mut session = TerminalSession::new(py);
        session.close(&owner)?;
        owner
            .getattr("_close_terminal")?
            .call_method1("assert_called_once_with", (py.None(), py.None(), py.None()))?;
        let process = mock.call0()?;
        let socket = mock.call0()?;
        let error = py.import("builtins")?.call_method0("ValueError")?;
        owner
            .getattr("server")?
            .getattr("start")?
            .setattr("side_effect", &error)?;
        let launch = (&process, &socket).into_pyobject(py)?;
        assert!(session.handshake(&owner, &launch).is_err());
        session.failed(&owner, &error)?;
        owner
            .getattr("_terminal_failed")?
            .call_method1("assert_called_once_with", (process, error))?;
        session.close(&owner)?;
        owner
            .getattr("_close_terminal")?
            .call_method1("assert_called_with", (socket, py.None(), py.None()))?;
        Ok(())
    })
}

#[test]
fn cancelled_handshake_awaits_failure_and_cleanup_before_restoring_output() -> PyResult<()> {
    Python::attach(|py| {
        let mocks = py.import("unittest.mock")?;
        let owner = mocks.call_method0("Mock")?;
        let failed = mocks.call_method0("AsyncMock")?;
        let close = mocks.call_method0("AsyncMock")?;
        owner.setattr("_terminal_failed", &failed)?;
        owner.setattr("_close_terminal", &close)?;
        let output = mocks.call_method0("MagicMock")?;
        let aio = py.import("asyncio")?;
        let cancel = aio.call_method0("CancelledError")?;
        let process = mocks.call_method0("Mock")?;
        let socket = mocks.call_method0("Mock")?;
        let mut task = TerminalRun::new(&owner);
        task.session.process = process.clone().unbind();
        task.session.connection = socket.clone().unbind();
        task.output.0 = Some(output.clone().unbind());
        task.phase = Phase::Handshake;
        task.enter(aio.call_method1("sleep", (0,)))?;
        let args = PyTuple::new(py, [&cancel])?;
        let error = task.throw(&args).unwrap_err();
        assert!(error.value(py).is(&cancel));
        failed.call_method1("assert_awaited_once_with", (process, &cancel))?;
        close.call_method1("assert_awaited_once_with", (socket, py.None(), py.None()))?;
        let exit = output.getattr("__exit__")?;
        exit.call_method0("assert_called_once")?;
        assert!(exit
            .getattr("call_args")?
            .getattr("args")?
            .get_item(1)?
            .is(cancel));
        assert!(matches!(task.phase, Phase::Done));
        Ok(())
    })
}

#[test]
fn application_error_is_raised_after_clean_terminal_exit() -> PyResult<()> {
    Python::attach(|py| {
        let mocks = py.import("unittest.mock")?;
        let owner = mocks.call_method0("Mock")?;
        let output = mocks.call_method0("MagicMock")?;
        let failure = py
            .import("builtins")?
            .call_method1("ValueError", ("fixture",))?;
        owner.setattr("scan_error", &failure)?;
        let mut task = TerminalRun::new(&owner);
        task.output.0 = Some(output.clone().unbind());
        task.phase = Phase::Close;
        let error = task
            .next_operation(py, Ok(py.None().into_bound(py)))
            .unwrap_err();
        assert!(error.value(py).is(failure));
        output
            .getattr("__exit__")?
            .call_method1("assert_called_once_with", (py.None(), py.None(), py.None()))?;
        assert!(task.output.0.is_none());
        Ok(())
    })
}
