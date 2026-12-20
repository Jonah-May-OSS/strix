//! Readiness, resource ceilings and cleanup for deferred sessions. Status
//! queries and close operations never initiate work on a pending backend.
use super::*;
use pyo3::types::{PyDict, PyTuple};

#[pyclass(module = "strix.runtime.status", subclass)]
pub(super) struct DeferredResources;
type Owner<'p> = Bound<'p, DeferredResources>;

fn set_limit(owner: &Owner<'_>, pending: &str, method: &str, limits: &Obj<'_>) -> PyResult<()> {
    let session = owner.getattr("_resolved")?;
    if session.is_none() {
        return owner.setattr(pending, limits);
    }
    session.call_method1(method, (limits,))?;
    Ok(())
}

async fn close_if_ready(owner: Py<DeferredResources>, method: &str) -> PyResult<()> {
    let op = Python::attach(|py| -> PyResult<_> {
        let session = owner.bind(py).getattr("_resolved")?;
        if session.is_none() {
            return Ok(None);
        }
        Ok(Some(session.call_method0(method)?.unbind()))
    })?;
    if let Some(op) = op {
        await_sdk::wait(op).await?;
    }
    Ok(())
}

#[pymethods]
impl DeferredResources {
    #[new]
    #[pyo3(signature=(*_args,**_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        Self
    }

    #[getter]
    fn pending(slf: &Owner<'_>) -> PyResult<bool> {
        Ok(slf.getattr("_resolved")?.is_none())
    }
    #[getter]
    fn bring_up<'p>(slf: &Owner<'p>) -> PyResult<Obj<'p>> {
        slf.getattr("_bring_up")
    }
    #[getter]
    fn client<'p>(slf: &Owner<'p>) -> PyResult<Obj<'p>> {
        slf.getattr("_client")
    }
    #[getter]
    fn state<'p>(slf: &Owner<'p>) -> PyResult<Obj<'p>> {
        let session = slf.getattr("_resolved")?;
        if session.is_none() {
            slf.getattr("_pending_state")
        } else {
            session.getattr("state")
        }
    }
    #[setter]
    fn set_state(slf: &Owner<'_>, value: &Obj<'_>) -> PyResult<()> {
        let session = slf.getattr("_resolved")?;
        if session.is_none() {
            slf.setattr("_pending_state", value)
        } else {
            session.setattr("state", value)
        }
    }
    fn _set_concurrency_limits(slf: &Owner<'_>, limits: &Obj<'_>) -> PyResult<()> {
        set_limit(slf, "_pending_limits", "_set_concurrency_limits", limits)
    }
    fn _set_archive_limits(slf: &Owner<'_>, limits: &Obj<'_>) -> PyResult<()> {
        set_limit(
            slf,
            "_pending_archive_limits",
            "_set_archive_limits",
            limits,
        )
    }

    fn _apply_pending_limits(slf: &Owner<'_>, session: &Obj<'_>) -> PyResult<()> {
        for (name, callback) in [
            ("_pending_limits", "_set_concurrency_limits"),
            ("_pending_archive_limits", "_set_archive_limits"),
        ] {
            let value = slf.getattr(name)?;
            if !value.is_none() {
                session.call_method1(callback, (value,))?;
            }
        }
        let manifest = slf.getattr("_pending_state")?.getattr("manifest")?;
        let state = session.getattr("state")?;
        if manifest.ne(state.getattr("manifest")?)? {
            let py = slf.py();
            let update = PyDict::new(py);
            update.set_item("manifest", manifest)?;
            let options = PyDict::new(py);
            options.set_item("update", update)?;
            session.setattr(
                "state",
                state.call_method("model_copy", (), Some(&options))?,
            )?;
        }
        Ok(())
    }

    async fn running(slf: Py<Self>) -> PyResult<bool> {
        let session = Python::attach(|py| slf.getattr(py, "_resolved"))?;
        if Python::attach(|py| session.is_none(py)) {
            return Python::attach(|py| {
                let pending = slf.bind(py).getattr("_bring_up")?;
                Ok(!pending.call_method0("done")?.is_truthy()?
                    || (!pending.call_method0("cancelled")?.is_truthy()?
                        && pending.call_method0("exception")?.is_none()))
            });
        }
        let value =
            await_sdk::wait(Python::attach(|py| session.call_method0(py, "running"))?).await?;
        Python::attach(|py| value.extract(py))
    }

    async fn stop(slf: Py<Self>) -> PyResult<()> {
        close_if_ready(slf, "stop").await
    }
    async fn shutdown(slf: Py<Self>) -> PyResult<()> {
        close_if_ready(slf, "shutdown").await
    }
    async fn aclose(slf: Py<Self>) -> PyResult<()> {
        close_if_ready(slf, "aclose").await
    }

    /// A cancellation can race with successful creation. Claim any finished
    /// pair for disposal before inspecting the final session reference.
    async fn teardown(slf: Py<Self>) -> PyResult<()> {
        let pending = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            if !Self::pending(owner)? {
                return Ok(None);
            }
            let task = Self::bring_up(owner)?;
            task.call_method0("cancel")?;
            Ok(Some(task.unbind()))
        })?;
        if let Some(task) = pending {
            if let Ok(pair) = await_sdk::wait(task).await {
                let _ = Python::attach(|py| -> PyResult<()> {
                    let (client, session) = pair.extract::<(Py<PyAny>, Py<PyAny>)>(py)?;
                    slf.call_method1(py, "_adopt", (client, session))?;
                    Ok(())
                });
            }
        }
        let delete = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let session = owner.getattr("_resolved")?;
            if session.is_none() {
                return Ok(None);
            }
            Ok(Some(
                Self::client(owner)?
                    .call_method1("delete", (session,))?
                    .unbind(),
            ))
        })?;
        if let Some(op) = delete {
            await_sdk::wait(op).await?;
        }
        Ok(())
    }
}

/// A pending client can be disposed without forcing it to resolve.
#[pyclass(module = "strix.runtime.deferred_session", subclass)]
pub(super) struct DeferredSandboxClient {
    #[pyo3(get, set)]
    _session: Py<PyAny>,
}

#[pymethods]
impl DeferredSandboxClient {
    #[new]
    fn new(session: Py<PyAny>) -> Self {
        Self { _session: session }
    }

    fn __getattr__<'p>(&self, py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
        let client = self._session.bind(py).getattr("client")?;
        if client.is_none() {
            return Err(pyo3::exceptions::PyAttributeError::new_err(format!(
                "sandbox client unavailable before bring-up finishes ({name})"
            )));
        }
        client.getattr(name)
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self._session)
    }
    fn __clear__(&mut self, py: Python<'_>) {
        self._session = py.None();
    }

    async fn delete(slf: Py<Self>, session: Py<PyAny>) -> PyResult<()> {
        let deferred = Python::attach(|py| {
            session.bind(py).is_instance(
                &py.import("strix.runtime.deferred_session")?
                    .getattr("DeferredSandboxSession")?,
            )
        })?;
        if deferred {
            await_sdk::wait(Python::attach(|py| session.call_method0(py, "teardown"))?).await?;
            return Ok(());
        }
        let owner = Python::attach(|py| slf.borrow(py)._session.clone_ref(py));
        let real = await_sdk::wait(Python::attach(|py| owner.call_method0(py, "resolve"))?).await?;
        let op = Python::attach(|py| {
            let target = if session.is(&owner) { real } else { session };
            owner
                .getattr(py, "client")?
                .call_method1(py, "delete", (target,))
        })?;
        await_sdk::wait(op).await?;
        Ok(())
    }
}

#[test]
fn limits_and_state_follow_resolution_without_starting_a_session() -> PyResult<()> {
    Python::attach(|py| {
        let base = py.get_type::<DeferredResources>();
        let owner = base
            .get_type()
            .call1(("Fake", (&base,), PyDict::new(py)))?
            .call0()?;
        owner.setattr("_resolved", py.None())?;
        assert!(owner.getattr("pending")?.is_truthy()?);
        owner.setattr("state", "queued")?;
        assert!(owner.getattr("state")?.eq("queued")?);
        owner.call_method1("_set_archive_limits", (17,))?;
        assert!(owner.getattr("_pending_archive_limits")?.eq(17)?);
        let session = py.import("unittest.mock")?.getattr("Mock")?.call0()?;
        owner.setattr("_resolved", &session)?;
        assert!(!owner.getattr("pending")?.is_truthy()?);
        owner.setattr("state", "closed")?;
        assert!(session.getattr("state")?.eq("closed")?);
        assert!(owner.getattr("_pending_state")?.eq("queued")?);
        owner.call_method1("_set_archive_limits", (23,))?;
        session
            .getattr("_set_archive_limits")?
            .call_method1("assert_called_once_with", (23,))?;
        Ok(())
    })
}
