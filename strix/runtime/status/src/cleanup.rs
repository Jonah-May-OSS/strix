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
