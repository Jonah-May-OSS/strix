//! The Go terminal is a child of the local UI. Its sockets and wait tasks
//! stay on the caller's asyncio loop, including during cancellation.
use super::*;
use crate::await_sdk::wait;
use pyo3::{
    coroutine::CancelHandle,
    exceptions::{PyProcessLookupError, PyRuntimeError},
    types::PyTuple,
};
use std::{
    future::{poll_fn, Future},
    pin::pin,
    task::Poll,
};

type Object = Py<PyAny>;
type Child = (Object, Object);

#[pyfunction]
fn init_exit_error(instance: &Obj<'_>, return_code: i64) -> PyResult<()> {
    instance.setattr("return_code", return_code)?;
    instance.setattr(
        "args",
        (format!("Bubble Tea TUI exited with status {return_code}"),),
    )
}

fn exit_error_type<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let init = py
        .import("functools")?
        .call_method1("partialmethod", (wrap_pyfunction!(init_exit_error, m)?,))?;
    let attrs = kw!(py,"__module__"=>m.name()?,"__init__"=>init);
    py.import("builtins")?.call_method1(
        "type",
        (
            "TuiProcessExitedError",
            (py.get_type::<PyRuntimeError>(),),
            attrs,
        ),
    )
}

fn wait_operation<'p>(process: &Obj<'p>) -> PyResult<Obj<'p>> {
    let aio = process.py().import("asyncio")?;
    if process.is_instance(&aio.getattr("subprocess")?.getattr("Process")?)? {
        process.call_method0("wait")
    } else {
        aio.call_method1("to_thread", (process.getattr("wait")?,))
    }
}

#[pyfunction]
async fn wait_process(process: Object) -> PyResult<Object> {
    let op = Python::attach(|py| wait_operation(process.bind(py)).map(Bound::unbind))?;
    wait(op).await
}

fn signal_process(process: &Obj<'_>, method: &str) -> PyResult<()> {
    match process.call_method0(method) {
        Err(e) if !e.is_instance_of::<PyProcessLookupError>(process.py()) => Err(e),
        _ => Ok(()),
    }
}

async fn wait_timeout(task: &Object) -> PyResult<()> {
    let op = Python::attach(|py| -> PyResult<_> {
        let aio = py.import("asyncio")?;
        let shield = aio.call_method1("shield", (task,))?;
        let timeout = sidecar(py)?.getattr("_PROCESS_EXIT_TIMEOUT")?;
        Ok(aio.call_method1("wait_for", (shield, timeout))?.unbind())
    })?;
    wait(op).await?;
    Ok(())
}

#[pyfunction]
async fn terminate_process(process: Object) -> PyResult<()> {
    let task = Python::attach(|py| -> PyResult<_> {
        let process = process.bind(py);
        if process.is_none() || !process.getattr("returncode")?.is_none() {
            return Ok(None);
        }
        signal_process(process, "terminate")?;
        Ok(Some(
            py.import("asyncio")?
                .call_method1("create_task", (wait_operation(process)?,))?
                .unbind(),
        ))
    })?;
    let Some(task) = task else {
        return Ok(());
    };
    match wait_timeout(&task).await {
        Err(e) if Python::attach(|py| e.is_instance_of::<PyTimeoutError>(py)) => {
            Python::attach(|py| signal_process(process.bind(py), "kill"))?;
            wait_timeout(&task).await
        }
        result => result,
    }
}

// Python may still own another reference in a worker or a traceback.
struct Socket(Object);
impl Socket {
    fn into_inner(mut self) -> Object {
        Python::attach(|py| std::mem::replace(&mut self.0, py.None()))
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        Python::attach(|py| {
            if !self.0.bind(py).is_none() {
                let _ = self.0.bind(py).call_method0("close");
            }
        });
    }
}

#[pyfunction]
async fn _launch_posix_tui_process(
    command: Object,
    env: Py<PyDict>,
    cwd: Object,
) -> PyResult<Child> {
    let (backend, _child, operation) = Python::attach(|py| -> PyResult<_> {
        let pair = py.import("socket")?.call_method0("socketpair")?;
        let backend = Socket(pair.get_item(0)?.unbind());
        let child = Socket(pair.get_item(1)?.unbind());
        let fd = child.0.bind(py).call_method0("fileno")?;
        env.bind(py).set_item("STRIX_TUI_FD", fd.str()?)?;
        let options = kw!(py, "env" => env, "cwd" => cwd, "pass_fds" => (fd,));
        let args = py
            .get_type::<PyTuple>()
            .call1((command,))?
            .cast_into::<PyTuple>()?;
        let op =
            py.import("asyncio")?
                .call_method("create_subprocess_exec", args, Some(&options))?;
        Ok((backend, child, op.unbind()))
    })?;
    let process = wait(operation).await?;
    Ok((process, backend.into_inner()))
}

async fn accept(
    listener: &Socket,
    token: Object,
    child: &Object,
    timeout: Option<f64>,
    mut cancel: CancelHandle,
) -> PyResult<Object> {
    let operation = Python::attach(|py| -> PyResult<_> {
        let accept = sidecar(py)?.getattr("_accept_authenticated_connection")?;
        Ok(py
            .import("asyncio")?
            .call_method1("to_thread", (accept, &listener.0, token, child, timeout))?
            .unbind())
    })?;
    let mut pending = pin!(wait(operation));
    poll_fn(|cx| {
        if let Poll::Ready(exc) = cancel.poll_cancelled(cx) {
            return Poll::Ready(Err(Python::attach(|py| {
                PyErr::from_value(exc.into_bound(py))
            })));
        }
        pending.as_mut().poll(cx)
    })
    .await
}

#[pyfunction(signature=(command,env,cwd,connect_timeout=None))]
async fn _launch_windows_tui_process(
    command: Object,
    env: Py<PyDict>,
    cwd: Object,
    connect_timeout: Option<f64>,
    #[pyo3(cancel_handle)] cancel: CancelHandle,
) -> PyResult<Child> {
    let (listener, token, process) = Python::attach(|py| -> PyResult<_> {
        let socket = py.import("socket")?;
        let listener = Socket(
            socket
                .call_method1(
                    "socket",
                    (socket.getattr("AF_INET")?, socket.getattr("SOCK_STREAM")?),
                )?
                .unbind(),
        );
        let token = _prepare_listener(listener.0.bind(py), env.bind(py))?.unbind();
        let opts = kw!(py,"env"=>env,"cwd"=>cwd);
        let process = py
            .import("subprocess")?
            .call_method("Popen", (command,), Some(&opts))?;
        Ok((listener, token, process.unbind()))
    })?;
    let result = accept(&listener, token, &process, connect_timeout, cancel).await;
    drop(listener);
    match result {
        Ok(connection) => Ok((process, connection)),
        Err(err) => {
            terminate_process(process).await?;
            Err(err)
        }
    }
}

#[pyfunction(signature=(command,env,cwd,connect_timeout=None))]
fn launch_tui_process<'p>(
    py: Python<'p>,
    command: &Obj<'p>,
    env: &Map<'p>,
    cwd: &Obj<'p>,
    connect_timeout: Option<f64>,
) -> PyResult<Obj<'p>> {
    let module = sidecar(py)?;
    if cfg!(windows) {
        module.call_method1(
            "_launch_windows_tui_process",
            (command, env, cwd, connect_timeout),
        )
    } else {
        module.call_method1("_launch_posix_tui_process", (command, env, cwd))
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add("TuiProcessExitedError", exit_error_type(m)?)?;
    m.add("_PROCESS_EXIT_TIMEOUT", 5.0)?;
    export!(
        m,
        wait_process,
        terminate_process,
        launch_tui_process,
        _launch_posix_tui_process,
        _launch_windows_tui_process
    )
}

#[test]
fn exit_error_retains_numeric_status() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "sidecar")?;
        let error = exit_error_type(&m)?.call1((17,))?;
        assert!(error.is_instance_of::<PyRuntimeError>());
        assert!(error.getattr("return_code")?.eq(17)?);
        assert_eq!(text(&error)?, "Bubble Tea TUI exited with status 17");
        Ok(())
    })
}

#[test]
fn posix_socketpair_passes_only_child_and_closes_it_on_return() -> PyResult<()> {
    Python::attach(|py| {
        let aio = py.import("asyncio")?;
        let mock = py.import("unittest.mock")?;
        let spawn = mock.call_method0("AsyncMock")?;
        let patch = mock.call_method1("patch", ("asyncio.create_subprocess_exec", &spawn))?;
        let environment = PyDict::new(py);
        let launch = wrap_pyfunction!(_launch_posix_tui_process, py)?;
        let op = launch.call1((
            PyList::new(py, ["terminal", "--test"])?,
            &environment,
            py.None(),
        ))?;
        patch.call_method0("start")?;
        let result = aio.call_method1("run", (op,));
        patch.call_method0("stop")?;
        let pair = result?;
        let backend = pair.get_item(1)?;
        backend.call_method1("settimeout", (1,))?;
        // EOF confirms the original child descriptor was closed.
        let bytes = backend.call_method1("recv", (1,))?;
        backend.call_method0("close")?;
        assert_eq!(bytes.len()?, 0);
        let args = spawn.getattr("await_args")?;
        assert!(args.getattr("args")?.eq(("terminal", "--test"))?);
        let fd = environment
            .get_item("STRIX_TUI_FD")?
            .unwrap()
            .extract::<String>()?
            .parse::<u64>()
            .unwrap();
        assert!(args.getattr("kwargs")?.get_item("pass_fds")?.eq((fd,))?);
        Ok(())
    })
}
