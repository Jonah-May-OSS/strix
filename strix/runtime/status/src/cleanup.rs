//! Relinquish cache ownership before awaiting any close. Each cleanup failure
//! is logged independently. Cancellation must propagate to the caller.
use super::*;
use pyo3::{exceptions::PyException, types::PyDict};

fn manager(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.runtime.session_manager")
}

fn log_error(err: PyErr, level: &str, message: &str, id: Option<&str>) -> PyResult<()> {
    Python::attach(|py| {
        if !err.is_instance_of::<PyException>(py) {
            return Err(err);
        }
        let logger = manager(py)?.getattr("logger")?;
        let opts = PyDict::new(py);
        opts.set_item("exc_info", err.value(py))?;
        match id {
            Some(id) => logger.call_method(level, (message, id), Some(&opts))?,
            None => logger.call_method(level, (message,), Some(&opts))?,
        };
        Ok(())
    })
}

// A failed close must not prevent independent resources from being
// released. Do propagate cancellation, KeyboardInterrupt and SystemExit.
fn best_effort(result: PyResult<Py<PyAny>>) -> PyResult<()> {
    match result {
        Err(e) if !Python::attach(|py| e.is_instance_of::<PyException>(py)) => Err(e),
        _ => Ok(()),
    }
}

pub(super) async fn settle(op: PyResult<Py<PyAny>>) -> PyResult<()> {
    best_effort(match op {
        Ok(task) => await_sdk::wait(task).await,
        Err(err) => Err(err),
    })
}

/// Settle outstanding tasks before closing their databases. Write one
/// final snapshot after closing external connections.
#[pyfunction(signature=(coordinator,root_id,sessions,registry))]
pub(super) async fn close_run_resources(
    coordinator: Py<PyAny>,
    root_id: Option<String>,
    sessions: Py<PyList>,
    registry: Py<PyAny>,
) -> PyResult<()> {
    if let Some(root) = root_id {
        settle(Python::attach(|py| {
            coordinator.call_method1(py, "cancel_descendants", (root,))
        }))
        .await?;
    }
    Python::attach(|py| -> PyResult<()> {
        for session in sessions.bind(py).iter() {
            best_effort(session.call_method0("close").map(Bound::unbind))?;
        }
        Ok(())
    })?;
    if !Python::attach(|py| registry.is_none(py)) {
        settle(Python::attach(|py| registry.call_method0(py, "close"))).await?;
    }
    settle(Python::attach(|py| {
        coordinator.call_method0(py, "_maybe_snapshot")
    }))
    .await
}

/// The create operation is shielded by the caller. Keep the follow-up
/// cleanup alive even after the cancelled owner releases its references.
#[pyfunction]
pub(super) fn schedule_discard(pending: &Obj<'_>) -> PyResult<()> {
    let py = pending.py();
    let api = manager(py)?;
    let tasks = api.getattr("_DISCARD_TASKS")?;
    let discard = api.call_method1("_discard_when_created", (pending,))?;
    let task = py
        .import("asyncio")?
        .call_method1("create_task", (discard,))?;
    tasks.call_method1("add", (&task,))?;
    task.call_method1("add_done_callback", (tasks.getattr("discard")?,))?;
    Ok(())
}

async fn delete(client: &Py<PyAny>, session: Py<PyAny>) -> PyResult<()> {
    let op = Python::attach(|py| client.call_method1(py, "delete", (session,)))?;
    await_sdk::wait(op).await?;
    Ok(())
}

#[pyfunction]
pub(super) async fn discard_session(client: Py<PyAny>, session: Py<PyAny>) -> PyResult<()> {
    if let Err(err) = delete(&client, session).await {
        log_error(
            err,
            "warning",
            "Discarding a half-started sandbox session failed",
            None,
        )?;
    }
    Ok(())
}

/// This task runs only after the original owner was cancelled. A failed
/// creation leaves no resources for the discard task to release.
#[pyfunction]
pub(super) async fn discard_when_created(create: Py<PyAny>) {
    if let Ok(pair) = await_sdk::wait(create).await {
        if let Ok((client, session)) = Python::attach(|py| pair.extract(py)) {
            let _ = discard_session(client, session).await;
        }
    }
}

#[pyfunction]
pub(super) async fn cleanup(scan_id: String) -> PyResult<()> {
    let bundle = Python::attach(|py| -> PyResult<_> {
        let m = manager(py)?;
        let entry = m
            .getattr("_SESSION_CACHE")?
            .call_method1("pop", (&scan_id, py.None()))?;
        if entry.is_none() {
            m.getattr("logger")?
                .call_method1("debug", ("cleanup(%s): no cached session", &scan_id))?;
            return Ok(None);
        }
        Ok(Some(entry.unbind()))
    })?;
    let Some(bundle) = bundle else {
        return Ok(());
    };
    let id = Some(scan_id.as_str());
    let close = async {
        let handle = Python::attach(|py| bundle.call_method1(py, "get", ("caido_client",)))?;
        if !Python::attach(|py| handle.is_none(py)) {
            let op = Python::attach(|py| handle.call_method0(py, "aclose"))?;
            await_sdk::wait(op).await?;
        }
        Ok(())
    }
    .await;
    if let Err(err) = close {
        log_error(
            err,
            "debug",
            "cleanup(%s): caido_client.aclose() raised",
            id,
        )?;
    }
    let client = Python::attach(|py| bundle.bind(py).get_item("client").map(Bound::unbind))?;
    let result = async {
        let session = Python::attach(|py| bundle.bind(py).get_item("session").map(Bound::unbind))?;
        delete(&client, session).await
    }
    .await;
    match result {
        Ok(()) => Python::attach(|py| -> PyResult<()> {
            manager(py)?
                .getattr("logger")?
                .call_method1("info", ("Cleaned up sandbox session for scan %s", &scan_id))?;
            Ok(())
        })?,
        Err(err) => log_error(
            err,
            "exception",
            "cleanup(%s): client.delete raised; container may need manual reaping",
            id,
        )?,
    }
    let closed = Python::attach(|py| -> PyResult<()> {
        let docker = py
            .import("builtins")?
            .call_method1("getattr", (client, "docker_client", py.None()))?;
        if !docker.is_none() {
            docker.call_method0("close")?;
        }
        Ok(())
    });
    if let Err(err) = closed {
        log_error(
            err,
            "debug",
            "cleanup(%s): docker_client.close() raised",
            id,
        )?;
    }
    Ok(())
}

/// Best effort only. An already removed container or a disconnected daemon
/// must not prevent SDK cleanup. Propagate unrelated programming errors.
#[pyfunction]
pub(super) fn stop_container(client: &Obj<'_>, session: &Obj<'_>) -> PyResult<()> {
    let py = client.py();
    let attr = py.import("builtins")?.getattr("getattr")?;
    let state = attr.call1((session.getattr("_inner")?, "state", py.None()))?;
    let id = attr.call1((state, "container_id", py.None()))?;
    if !id.is_truthy()? {
        return Ok(());
    }
    let kill = || {
        client
            .getattr("docker_client")?
            .getattr("containers")?
            .call_method1("get", (id,))?
            .call_method0("kill")
    };
    if let Err(err) = kill() {
        let errors = py.import("docker.errors")?;
        if !err.is_instance(py, &errors.getattr("NotFound")?)
            && !err.is_instance(py, &errors.getattr("APIError")?)
            && !err.is_instance(
                py,
                &py.import("requests.exceptions")?
                    .getattr("RequestException")?,
            )
        {
            return Err(err);
        }
    }
    Ok(())
}

#[test]
fn disposal_errors_do_not_swallow_shutdown_signals() -> PyResult<()> {
    Python::attach(|py| {
        best_effort(Err(pyo3::exceptions::PyRuntimeError::new_err("closed")))?;
        let cancelled = py.import("asyncio")?.getattr("CancelledError")?;
        let err = PyErr::from_value(cancelled.call0()?);
        assert!(best_effort(Err(err))
            .unwrap_err()
            .is_instance(py, &cancelled));
        Ok(())
    })
}
