//! Budget and operator flags persisted by the run snapshot. The operator's
//! own hold stays distinct from a provider-imposed pause. Python retains
//! the callback references so cycles remain visible to its garbage collector.
use super::*;

#[pyclass(subclass, module = "strix.storage")]
#[derive(Default)]
pub(super) struct BudgetState {
    #[pyo3(get, set)]
    _budget_stopped: bool,
    #[pyo3(get, set)]
    _reserve_stopped: bool,
    #[pyo3(get, set)]
    _budget_paused: bool,
    #[pyo3(get, set)]
    _operator_paused: bool,
    #[pyo3(get, set)]
    _operator_hold: bool,
    #[pyo3(get, set)]
    _resume_epoch: u64,
    #[pyo3(get, set)]
    _pause_reason: Option<String>,
    #[pyo3(get, set)]
    _pause_detail: Option<String>,
    #[pyo3(get, set)]
    _budget_policy: String,
}

async fn snapshot_lock(owner: &Py<BudgetState>) -> PyResult<async_lock::WriteLock> {
    let lock = Python::attach(|py| owner.getattr(py, "_lock"))?;
    async_lock::acquire(lock).await
}

fn wake_stopped(owner: &Bound<'_, BudgetState>) -> PyResult<()> {
    for runtime in owner
        .getattr("runtimes")?
        .call_method0("values")?
        .try_iter()?
    {
        runtime?.getattr("wake")?.call_method0("set")?;
    }
    Ok(())
}

#[pymethods]
impl BudgetState {
    fn set_snapshot_path(slf: &Bound<'_, Self>, path: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_snapshot_path", path)
    }

    fn mark_shutting_down(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.setattr("is_shutting_down", true)?;
        let approvals = slf.getattr("action_approvals")?;
        if !approvals.is_none() {
            approvals.call_method0("block_pending")?;
        }
        Ok(())
    }

    // These transitions run inside the caller's asyncio critical section.
    // Release the mutable borrow before waking tasks or invoking a callback.
    fn _stop_budget_locked(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.borrow_mut()._budget_stopped = true;
        wake_stopped(slf)
    }
    fn _reserve_locked(slf: &Bound<'_, Self>) -> PyResult<Option<String>> {
        if slf.borrow()._reserve_stopped {
            return Ok(None);
        }
        slf.borrow_mut()._reserve_stopped = true;
        wake_stopped(slf)?;
        for (id, parent) in slf.getattr("parent_of")?.cast::<PyDict>()?.iter() {
            if parent.is_none() {
                return Ok(Some(id.extract()?));
            }
        }
        Ok(None)
    }
    fn _hold_budget_locked(&mut self) {
        self._budget_paused = true;
        self._operator_paused = true;
        self._operator_hold = true;
    }
    fn _park_budget_locked(slf: &Bound<'_, Self>, agent_id: &str) -> PyResult<bool> {
        if !slf
            .getattr("statuses")?
            .call_method1("get", (agent_id,))?
            .eq("running")?
        {
            return Ok(false);
        }
        slf.call_method1("_set_status_locked", (agent_id, "budget_paused"))?;
        Ok(true)
    }
    fn _hold_provider_locked(
        slf: &Bound<'_, Self>,
        agent_id: &str,
        reason: String,
        detail: String,
    ) -> PyResult<(bool, u64)> {
        let (first, epoch) = {
            let mut state = slf.borrow_mut();
            let first = state._pause_reason.is_none();
            state._budget_paused = true;
            state._operator_paused = true;
            state._pause_reason = Some(reason);
            state._pause_detail = Some(detail);
            (first, state._resume_epoch)
        };
        Self::_park_budget_locked(slf, agent_id)?;
        Ok((first, epoch))
    }

    async fn graph_snapshot(slf: Py<Self>) -> PyResult<Py<pyo3::types::PyTuple>> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| snapshot::graph_snapshot(slf.bind(py)).map(Bound::unbind))
    }
    async fn snapshot(slf: Py<Self>) -> PyResult<Py<PyDict>> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| snapshot::run_snapshot(slf.bind(py)).map(Bound::unbind))
    }
    async fn _maybe_snapshot(slf: Py<Self>) -> PyResult<()> {
        let path = Python::attach(|py| slf.getattr(py, "_snapshot_path"))?;
        if Python::attach(|py| path.is_none(py)) {
            return Ok(());
        }
        let result = async {
            // Serialize immediately after copying, without another scheduled
            // callback that could let a stale snapshot overtake a newer one.
            let data = Self::snapshot(Python::attach(|py| slf.clone_ref(py))).await?;
            Python::attach(|py| save_records(path.extract(py)?, data.bind(py)))
        }
        .await;
        if let Err(err) = result {
            Python::attach(|py| -> PyResult<()> {
                if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    return Err(err);
                }
                let opts = PyDict::new(py);
                opts.set_item("exc_info", err.value(py))?;
                py.import("strix.core.agents")?
                    .getattr("logger")?
                    .call_method(
                        "exception",
                        ("coordinator snapshot to %s failed", path),
                        Some(&opts),
                    )?;
                Ok(())
            })?;
        }
        Ok(())
    }

    #[new]
    fn new() -> Self {
        Self {
            _budget_policy: "stop".into(),
            ..Self::default()
        }
    }
    #[getter]
    fn budget_stopped(&self) -> bool {
        self._budget_stopped
    }
    #[getter]
    fn reserve_stopped(&self) -> bool {
        self._reserve_stopped
    }
    #[getter]
    fn budget_paused(&self) -> bool {
        self._budget_paused
    }
    #[getter]
    fn operator_paused(&self) -> bool {
        self._operator_paused
    }
    #[getter]
    fn operator_hold(&self) -> bool {
        self._operator_hold
    }
    #[getter]
    fn resume_epoch(&self) -> u64 {
        self._resume_epoch
    }
    #[getter]
    fn pause_reason(&self) -> Option<String> {
        self._pause_reason.clone()
    }
    #[getter]
    fn pause_detail(&self) -> Option<String> {
        self._pause_detail.clone()
    }
    #[getter]
    fn budget_policy(&self) -> String {
        self._budget_policy.clone()
    }

    fn set_budget_policy(&mut self, policy: String) {
        self._budget_policy = policy;
    }
    fn set_budget_extender(slf: &Bound<'_, Self>, extend: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_extend_budget", extend)
    }
    fn set_budget_limit_setter(slf: &Bound<'_, Self>, setter: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_set_budget_limit", setter)
    }
}

#[test]
fn operator_hold_is_distinct_from_provider_pause() -> PyResult<()> {
    Python::attach(|py| {
        let state = Bound::new(py, BudgetState::new())?;
        assert!(state.getattr("budget_policy")?.eq("stop")?);
        state.setattr("_operator_paused", true)?;
        state.setattr("_pause_reason", "quota")?;
        assert!(!state.getattr("operator_hold")?.is_truthy()?);
        state.setattr("_operator_hold", true)?;
        state.setattr("_pause_reason", py.None())?;
        assert!(state.getattr("operator_hold")?.is_truthy()?);
        assert!(state.setattr("budget_paused", false).is_err());
        Ok(())
    })
}
