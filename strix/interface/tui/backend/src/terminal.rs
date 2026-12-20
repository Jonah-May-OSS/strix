//! Per-launch resources. Keep the actual awaits in the caller's asyncio
//! task so cancellation runs its finally block, including partial startup.
use super::*;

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
