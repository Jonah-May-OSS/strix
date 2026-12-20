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

/// Preserve sibling insertion order and stop leaves before their parents.
/// A corrupt cyclic snapshot must not trap the operator in an infinite loop.
fn stop_order(parents: &Bound<'_, PyDict>, root: &str) -> PyResult<Vec<String>> {
    use std::collections::{HashMap, HashSet};
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (child, parent) in parents.iter() {
        if !parent.is_none() {
            children
                .entry(parent.extract()?)
                .or_default()
                .push(child.extract()?);
        }
    }
    let mut stack = vec![root.to_owned()];
    let mut seen = HashSet::new();
    let mut order = Vec::new();
    while let Some(id) = stack.pop() {
        if seen.insert(id.clone()) {
            if let Some(descendants) = children.remove(&id) {
                stack.extend(descendants);
            }
            order.push(id);
        }
    }
    order.reverse();
    Ok(order)
}

async fn snapshot_lock(owner: &Py<BudgetState>) -> PyResult<async_lock::WriteLock> {
    let lock = Python::attach(|py| owner.getattr(py, "_lock"))?;
    async_lock::acquire(lock).await
}

// Release the state lock before taking a fresh snapshot. Use Python's integer
// addition so even a large persisted count cannot wrap back to zero.
async fn increment_counter(
    owner: Py<BudgetState>,
    name: &str,
    agent_id: String,
) -> PyResult<Py<PyAny>> {
    let count = {
        let _lock = snapshot_lock(&owner).await?;
        Python::attach(|py| -> PyResult<_> {
            let map = owner.bind(py).getattr(name)?;
            let count = map.call_method1("get", (&agent_id, 0))?.add(1)?;
            map.set_item(agent_id, &count)?;
            Ok(count.unbind())
        })?
    };
    BudgetState::_maybe_snapshot(owner).await?;
    Ok(count)
}
async fn reset_counter(owner: Py<BudgetState>, name: &str, agent_id: String) -> PyResult<()> {
    let changed = {
        let _lock = snapshot_lock(&owner).await?;
        Python::attach(|py| -> PyResult<bool> {
            Ok(!owner
                .bind(py)
                .getattr(name)?
                .call_method1("pop", (agent_id, py.None()))?
                .is_none())
        })?
    };
    if changed {
        BudgetState::_maybe_snapshot(owner).await?;
    }
    Ok(())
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
    fn _init_records(slf: &Bound<'_, Self>) -> PyResult<()> {
        session_records::initialize(slf)
    }

    #[pyo3(signature=(agent_id,status,*,error=None))]
    fn _set_status_locked(
        slf: &Bound<'_, Self>,
        agent_id: &str,
        status: &str,
        error: Option<&str>,
    ) -> PyResult<()> {
        session_records::record_status(slf, agent_id, status, error, true)
    }

    /// Record identity and persisted display metadata under one lock. The
    /// SDK owns live objects, which are kept in a separate record.
    #[pyo3(signature=(agent_id,name,parent_id,*,task=None,skills=None,model=None,effort=None))]
    #[allow(clippy::too_many_arguments)]
    async fn register(
        slf: Py<Self>,
        agent_id: String,
        name: String,
        parent_id: Option<String>,
        task: Option<String>,
        skills: Option<Py<PyAny>>,
        model: Option<String>,
        effort: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        {
            let _guard = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<()> {
                let owner = slf.bind(py);
                let metadata = PyDict::new(py);
                metadata.set_item("task", task.unwrap_or_default())?;
                let tags = match skills {
                    Some(items) => py.get_type::<PyList>().call1((items,))?,
                    None => PyList::empty(py).into_any(),
                };
                metadata.set_item("skills", tags)?;
                if let Some(value) = model.filter(|s| !s.is_empty()) {
                    metadata.set_item("model", value)?;
                }
                if let Some(value) = effort {
                    metadata.set_item("effort", value)?;
                }
                owner.getattr("statuses")?.set_item(&agent_id, "running")?;
                owner
                    .getattr("parent_of")?
                    .set_item(&agent_id, &parent_id)?;
                owner.getattr("names")?.set_item(&agent_id, &name)?;
                owner
                    .getattr("pending_counts")?
                    .call_method1("setdefault", (&agent_id, 0))?;
                owner.getattr("metadata")?.set_item(&agent_id, metadata)?;
                session_records::runtime(owner, &agent_id)?;
                Ok(())
            })?;
        }
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1(
                    "info",
                    (
                        "agent.register %s (%s) parent=%s",
                        agent_id,
                        name,
                        parent_id
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "-".into()),
                    ),
                )
                .map(|_| ())
        })?;
        Self::_maybe_snapshot(slf).await
    }

    /// A partial update must preserve references owned by other callers.
    #[pyo3(signature=(agent_id,*,model=None,session=None,task=None,interrupt_on_message=None,resumable=None))]
    async fn attach_runtime(
        slf: Py<Self>,
        agent_id: String,
        model: Option<String>,
        session: Option<Py<PyAny>>,
        task: Option<Py<PyAny>>,
        interrupt_on_message: Option<bool>,
        resumable: Option<bool>,
    ) -> PyResult<()> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let entry = session_records::runtime(slf.bind(py), &agent_id)?;
            if let Some(value) = model {
                entry.setattr("model", value)?;
            }
            if let Some(value) = session {
                entry.setattr("session", value)?;
            }
            if let Some(value) = task {
                entry.setattr("task", value)?;
            }
            if let Some(value) = interrupt_on_message {
                entry.setattr("interrupt_on_message", value)?;
            }
            if let Some(value) = resumable {
                entry.setattr("resumable", value)?;
            }
            Ok(())
        })
    }

    #[pyo3(signature=(agent_id,status,*,error=None))]
    async fn set_status(
        slf: Py<Self>,
        agent_id: String,
        status: String,
        error: Option<String>,
    ) -> PyResult<()> {
        Self::publish_status(slf, agent_id, status, error, None).await
    }

    #[pyo3(signature=(agent_id,*,wait_kind))]
    async fn park_waiting(slf: Py<Self>, agent_id: String, wait_kind: String) -> PyResult<()> {
        Self::publish_status(slf, agent_id, "waiting".into(), None, Some(wait_kind)).await
    }

    /// Claim the legacy extension once. The callback may inspect state or
    /// raise, so release the lock before invoking it, even for an empty roster.
    async fn _claim_budget_extension(slf: Py<Self>) -> PyResult<Vec<String>> {
        let ids = {
            let _guard = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<_> {
                let owner = slf.bind(py);
                if !owner.borrow()._budget_paused {
                    return Ok(None);
                }
                let mut ids = Vec::<String>::new();
                for (id, status) in owner.getattr("statuses")?.cast::<PyDict>()?.iter() {
                    if status.eq("budget_paused")? {
                        ids.push(id.extract()?);
                    }
                }
                owner.borrow_mut()._budget_paused = false;
                Ok(Some(ids))
            })?
        };
        let Some(ids) = ids else {
            return Ok(Vec::new());
        };
        Python::attach(|py| -> PyResult<()> {
            let extend = slf.bind(py).getattr("_extend_budget")?;
            if !extend.is_none() {
                extend.call0()?;
            }
            Ok(())
        })?;
        Ok(ids)
    }

    async fn mark_running(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        {
            let _guard = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<()> {
                let owner = slf.bind(py);
                if owner.getattr("statuses")?.contains(&agent_id)? {
                    Self::_set_running_locked(owner, &agent_id)?;
                }
                Ok(())
            })?;
        }
        Self::_maybe_snapshot(slf).await
    }

    /// A stop or a change of wait reason wins over a stale UI wake-up.
    async fn resume_silent_user_wait(slf: Py<Self>, agent_id: String) -> PyResult<bool> {
        {
            let _guard = snapshot_lock(&slf).await?;
            let changed = Python::attach(|py| -> PyResult<bool> {
                let owner = slf.bind(py);
                if !owner
                    .getattr("statuses")?
                    .call_method1("get", (&agent_id,))?
                    .eq("waiting")?
                    || !owner
                        .getattr("wait_kinds")?
                        .call_method1("get", (&agent_id,))?
                        .eq("user")?
                {
                    return Ok(false);
                }
                Self::_set_running_locked(owner, &agent_id)?;
                Ok(true)
            })?;
            if !changed {
                return Ok(false);
            }
        }
        Self::_maybe_snapshot(slf).await?;
        Ok(true)
    }

    fn _set_running_locked(slf: &Bound<'_, Self>, agent_id: &str) -> PyResult<()> {
        session_records::record_status(slf, agent_id, "running", None, false)
    }

    fn _unreachable_locked(slf: &Bound<'_, Self>, agent_id: &str) -> PyResult<bool> {
        let status = slf.getattr("statuses")?.call_method1("get", (agent_id,))?;
        session_records::unreachable(slf, agent_id, &status)
    }

    /// Return both values from a single snapshot. An unknown ID is
    /// distinguishable from a completed, non-resumable record.
    async fn reachability(slf: Py<Self>, agent_id: String) -> PyResult<(bool, Py<PyAny>)> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let owner = slf.bind(py);
            let status = owner
                .getattr("statuses")?
                .call_method1("get", (&agent_id,))?;
            Ok((
                !status.is_none() && !session_records::unreachable(owner, &agent_id, &status)?,
                status.unbind(),
            ))
        })
    }

    /// Completion reports and terminal notices share one slot per stint.
    async fn claim_parent_notice(slf: Py<Self>, agent_id: String) -> PyResult<bool> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let notified = slf.bind(py).getattr("_parent_notified")?;
            if notified.contains(&agent_id)? {
                return Ok(false);
            }
            notified.call_method1("add", (agent_id,))?;
            Ok(true)
        })
    }

    async fn attach_stream(slf: Py<Self>, agent_id: String, stream: Py<PyAny>) -> PyResult<()> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            session_records::runtime(slf.bind(py), &agent_id)?.setattr("stream", stream)
        })
    }
    /// A stale cleanup must never clear a newer stream.
    async fn detach_stream(slf: Py<Self>, agent_id: String, stream: Py<PyAny>) -> PyResult<()> {
        let _guard = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let entry = session_records::runtime(slf.bind(py), &agent_id)?;
            if entry.getattr("stream")?.is(&stream) {
                entry.setattr("stream", py.None())?;
            }
            Ok(())
        })
    }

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

    /// Revoke approvals and wake parked waiters before cancelling the stream.
    async fn request_stop(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        let stream = {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<_> {
                let owner = slf.bind(py);
                let statuses = owner.getattr("statuses")?;
                if !statuses.contains(&agent_id)? {
                    return Ok(None);
                }
                statuses.set_item(&agent_id, "stopped")?;
                let approvals = owner.getattr("action_approvals")?;
                if !approvals.is_none() {
                    approvals.call_method1("block_pending", (&agent_id,))?;
                }
                let runtime = session_records::runtime(owner, &agent_id)?;
                runtime.getattr("wake")?.call_method0("set")?;
                Ok(Some(runtime.getattr("stream")?.unbind()))
            })?
        };
        let Some(stream) = stream else {
            return Ok(());
        };
        Python::attach(|py| -> PyResult<()> {
            if !stream.is_none(py) {
                let opts = PyDict::new(py);
                opts.set_item("mode", "after_turn")?;
                stream.bind(py).call_method("cancel", (), Some(&opts))?;
            }
            Ok(())
        })?;
        Self::_maybe_snapshot(slf).await
    }

    async fn cancel_descendants(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        let tasks = {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<_> {
                let owner = slf.bind(py);
                let runtimes = owner.getattr("runtimes")?;
                let mut tasks = Vec::new();
                for id in stop_order(owner.getattr("parent_of")?.cast()?, &agent_id)? {
                    let Some(runtime) = runtimes.cast::<PyDict>()?.get_item(id)? else {
                        continue;
                    };
                    let task = runtime.getattr("task")?;
                    if !task.is_none() && !task.call_method0("done")?.is_truthy()? {
                        tasks.push(task.unbind());
                    }
                }
                Ok(tasks)
            })?
        };
        if tasks.is_empty() {
            return Ok(());
        }
        let join = Python::attach(|py| -> PyResult<_> {
            for task in &tasks {
                task.call_method0(py, "cancel")?;
            }
            let opts = PyDict::new(py);
            opts.set_item("return_exceptions", true)?;
            Ok(py
                .import("asyncio")?
                .call_method("gather", pyo3::types::PyTuple::new(py, tasks)?, Some(&opts))?
                .unbind())
        })?;
        await_sdk::wait(join).await?;
        Ok(())
    }

    /// Stop a subtree leaves-first and report which entries were stopped.
    async fn cancel_descendants_graceful(slf: Py<Self>, agent_id: String) -> PyResult<Vec<String>> {
        let order = {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| stop_order(slf.bind(py).getattr("parent_of")?.cast()?, &agent_id))?
        };
        for id in &order {
            await_sdk::wait(Python::attach(|py| {
                slf.call_method1(py, "request_stop", (id,))
            })?)
            .await?;
        }
        Self::_maybe_snapshot(slf).await?;
        Ok(order)
    }

    async fn active_agents_except(slf: Py<Self>, agent_id: String) -> PyResult<Vec<Py<PyDict>>> {
        let _lock = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let active = py.import("strix.core.agents")?.getattr("ACTIVE_STATUSES")?;
            Ok(snapshot::status_rows(slf.bind(py), &agent_id, &active)?
                .into_iter()
                .map(Bound::unbind)
                .collect())
        })
    }

    /// Signal a budget stop and wake all parked waiters.
    async fn trigger_budget_stop(slf: Py<Self>) -> PyResult<()> {
        let _lock = snapshot_lock(&slf).await?;
        Python::attach(|py| Self::_stop_budget_locked(slf.bind(py)))
    }

    async fn claim_reserve_notification(slf: Py<Self>) -> PyResult<Option<String>> {
        let _lock = snapshot_lock(&slf).await?;
        Python::attach(|py| Self::_reserve_locked(slf.bind(py)))
    }

    async fn pause_for_budget(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| slf.borrow_mut(py)._budget_paused = true);
        }
        await_sdk::wait(Python::attach(|py| {
            slf.call_method1(py, "set_status", (agent_id, "budget_paused"))
        })?)
        .await?;
        Ok(())
    }

    /// Never overwrite a stop that raced with the budget check.
    async fn park_for_budget(slf: Py<Self>, agent_id: String) -> PyResult<bool> {
        {
            let _lock = snapshot_lock(&slf).await?;
            if !Python::attach(|py| Self::_park_budget_locked(slf.bind(py), &agent_id))? {
                return Ok(false);
            }
        }
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1("info", ("agent.status %s=budget_paused", agent_id))
                .map(|_| ())
        })?;
        Self::_maybe_snapshot(slf).await?;
        Ok(true)
    }

    /// Remember the provider hold independently of the operator's hold.
    async fn pause_for_provider(
        slf: Py<Self>,
        agent_id: String,
        reason: String,
        detail: String,
    ) -> PyResult<u64> {
        let (first, epoch) = {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| {
                Self::_hold_provider_locked(slf.bind(py), &agent_id, reason.clone(), detail.clone())
            })?
        };
        if first {
            Python::attach(|py| {
                py.import("strix.core.agents")?
                    .getattr("logger")?
                    .call_method1(
                        "warning",
                        (
                            "scan paused: the LLM provider rejected a call (%s): %s",
                            reason,
                            detail,
                        ),
                    )
                    .map(|_| ())
            })?;
        }
        Self::_maybe_snapshot(slf).await?;
        Ok(epoch)
    }

    /// Hold further spending without cancelling a call in progress.
    async fn pause_budget(slf: Py<Self>) -> PyResult<()> {
        {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| slf.borrow_mut(py)._hold_budget_locked());
        }
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1("info", ("scan paused by the operator",))
                .map(|_| ())
        })?;
        Self::_maybe_snapshot(slf).await
    }
    /// Lifting provider restrictions must not release an independent
    /// operator hold. Check and update both flags in one critical section.
    async fn lift_provider_pause(slf: Py<Self>) -> PyResult<Vec<String>> {
        let changed = {
            let _guard = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<_> {
                let owner = slf.bind(py);
                let Some(held) = owner.borrow_mut().take_provider_pause() else {
                    return Ok(None);
                };
                if held {
                    return Ok(Some((true, Vec::new())));
                }
                Ok(Some((false, Self::release_budget_locked(owner)?)))
            })?
        };
        let Some((held, woken)) = changed else {
            return Ok(Vec::new());
        };
        if !held {
            Self::log_release(woken.len())?;
        }
        Self::_maybe_snapshot(slf).await?;
        Ok(woken)
    }

    /// Restoring a snapshot has no active waiters. Preserve stopped rows and
    /// explicit holds while clearing only the expired provider restriction.
    async fn clear_restored_provider_pause(slf: Py<Self>) -> PyResult<bool> {
        {
            let _guard = snapshot_lock(&slf).await?;
            if !Python::attach(|py| -> PyResult<bool> {
                let owner = slf.bind(py);
                {
                    let mut state = owner.borrow_mut();
                    match state.take_provider_pause() {
                        None => return Ok(false),
                        Some(true) => return Ok(true),
                        Some(false) => {
                            state._budget_paused = false;
                            state._operator_paused = false;
                        }
                    }
                }
                let statuses = owner.getattr("statuses")?;
                for (id, status) in statuses.cast::<PyDict>()?.iter() {
                    if status.eq("budget_paused")? {
                        statuses.set_item(id, "running")?;
                    }
                }
                Ok(true)
            })? {
                return Ok(false);
            }
        }
        Self::_maybe_snapshot(slf).await?;
        Ok(true)
    }

    /// Validate a replacement cap through the accounting hook before
    /// changing any pause flags. A rejected cap leaves the hold intact.
    #[pyo3(signature=(*,max_budget_usd=None))]
    async fn resume_budget(
        slf: Py<Self>,
        max_budget_usd: Option<Py<PyAny>>,
    ) -> PyResult<Vec<String>> {
        if let Some(limit) = max_budget_usd {
            Python::attach(|py| -> PyResult<()> {
                let setter = slf.bind(py).getattr("_set_budget_limit")?;
                if !setter.is_none() {
                    setter.call1((limit,))?;
                }
                Ok(())
            })?;
        }
        let woken = {
            let _guard = snapshot_lock(&slf).await?;
            Python::attach(|py| Self::release_budget_locked(slf.bind(py)))?
        };
        Self::log_release(woken.len())?;
        Self::_maybe_snapshot(slf).await?;
        Ok(woken)
    }

    /// A stop wins over a concurrent budget change. Check the epoch and
    /// clear the event under the same lock to avoid losing a notification.
    #[pyo3(signature=(agent_id,*,parked_epoch))]
    async fn wait_for_budget_resume(
        slf: Py<Self>,
        agent_id: String,
        parked_epoch: u64,
    ) -> PyResult<()> {
        enum State {
            Stopped,
            Released,
            Waiting(Py<PyAny>),
        }
        loop {
            let next = {
                let _guard = snapshot_lock(&slf).await?;
                Python::attach(|py| -> PyResult<_> {
                    let owner = slf.bind(py);
                    let row = session_records::runtime(owner, &agent_id)?;
                    if owner.borrow()._budget_stopped
                        || !owner
                            .getattr("statuses")?
                            .call_method1("get", (&agent_id,))?
                            .eq("budget_paused")?
                    {
                        return Ok(State::Stopped);
                    }
                    if owner.borrow()._resume_epoch != parked_epoch {
                        session_records::record_status(owner, &agent_id, "running", None, true)?;
                        return Ok(State::Released);
                    }
                    let wake = row.getattr("wake")?;
                    wake.call_method0("clear")?;
                    Ok(State::Waiting(wake.unbind()))
                })?
            };
            match next {
                State::Stopped => return Ok(()),
                State::Released => break,
                State::Waiting(event) => {
                    await_sdk::wait(Python::attach(|py| event.call_method0(py, "wait"))?).await?;
                }
            }
        }
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1("info", ("agent.status %s=running", agent_id))
                .map(|_| ())
        })?;
        Self::_maybe_snapshot(slf).await
    }

    /// Reconcile a restored spending limit without dropping an operator hold.
    #[pyo3(signature=(*,budget_stopped,reserve_stopped,budget_paused=false))]
    async fn reset_budget_stops(
        slf: Py<Self>,
        budget_stopped: bool,
        reserve_stopped: bool,
        budget_paused: bool,
    ) -> PyResult<()> {
        {
            let _lock = snapshot_lock(&slf).await?;
            Python::attach(|py| -> PyResult<()> {
                {
                    let mut state = slf.borrow_mut(py);
                    state._budget_stopped = budget_stopped;
                    state._reserve_stopped = reserve_stopped;
                    if budget_paused {
                        return Ok(());
                    }
                    state._budget_paused = state._operator_paused;
                }
                let statuses = slf.bind(py).getattr("statuses")?;
                for (id, status) in statuses.cast::<PyDict>()?.iter() {
                    if status.eq("budget_paused")? {
                        statuses.set_item(id, "waiting")?;
                    }
                }
                Ok(())
            })?;
        }
        Self::_maybe_snapshot(slf).await
    }

    /// Read the wait annotation from the same snapshot as the status map.
    async fn wait_kind_of(slf: Py<Self>, agent_id: String) -> PyResult<Py<PyAny>> {
        let _lock = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            slf.getattr(py, "wait_kinds")?
                .call_method1(py, "get", (agent_id,))
        })
    }

    /// The recovery allowance persists across restarts to prevent unbounded spend.
    async fn record_recovery(slf: Py<Self>, agent_id: String) -> PyResult<Py<PyAny>> {
        increment_counter(slf, "recovery_counts", agent_id).await
    }
    async fn reset_recovery(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        reset_counter(slf, "recovery_counts", agent_id).await
    }
    /// Account for idle wakeups separately from ordinary recovery attempts.
    async fn record_idle_resume(slf: Py<Self>, agent_id: String) -> PyResult<Py<PyAny>> {
        increment_counter(slf, "idle_resume_counts", agent_id).await
    }
    async fn reset_idle_resumes(slf: Py<Self>, agent_id: String) -> PyResult<()> {
        reset_counter(slf, "idle_resume_counts", agent_id).await
    }

    /// Restore persisted metadata under the same lock used by snapshot readers.
    async fn restore(slf: Py<Self>, snap: Py<PyDict>) -> PyResult<()> {
        let _lock = snapshot_lock(&slf).await?;
        Python::attach(|py| {
            let owner = slf.bind(py);
            let mailboxes = snapshot::restore_snapshot(owner, snap.bind(py))?;
            let runtimes = owner.getattr("runtimes")?;
            let runtime = py.import("strix.core.agents")?.getattr("AgentRuntime")?;
            for (id, messages) in mailboxes.iter() {
                runtimes
                    .call_method1("setdefault", (id, runtime.call0()?))?
                    .setattr("mailbox", messages)?;
            }
            for id in owner.getattr("statuses")?.try_iter()? {
                let id = id?;
                if !runtimes.contains(&id)? {
                    runtimes.set_item(id, runtime.call0()?)?;
                }
            }
            Ok(())
        })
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

impl BudgetState {
    // Publish the wait annotation and status atomically. Release the lock
    // before calling logging handlers or taking a new snapshot.
    async fn publish_status(
        slf: Py<Self>,
        agent_id: String,
        status: String,
        error: Option<String>,
        wait: Option<String>,
    ) -> PyResult<()> {
        {
            let _guard = snapshot_lock(&slf).await?;
            let changed = Python::attach(|py| -> PyResult<bool> {
                let owner = slf.bind(py);
                if !owner.getattr("statuses")?.contains(&agent_id)? {
                    return Ok(false);
                }
                if let Some(kind) = wait {
                    owner.getattr("wait_kinds")?.set_item(&agent_id, kind)?;
                }
                session_records::record_status(owner, &agent_id, &status, error.as_deref(), true)?;
                Ok(true)
            })?;
            if !changed {
                return Ok(());
            }
        }
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1("info", ("agent.status %s=%s", agent_id, status))
                .map(|_| ())
        })?;
        Self::_maybe_snapshot(slf).await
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
    fn take_provider_pause(&mut self) -> Option<bool> {
        self._pause_reason.take()?;
        self._pause_detail = None;
        Some(self._operator_hold)
    }

    fn release_budget_locked(owner: &Bound<'_, Self>) -> PyResult<Vec<String>> {
        {
            let mut state = owner.borrow_mut();
            state._resume_epoch = state._resume_epoch.checked_add(1).ok_or_else(|| {
                pyo3::exceptions::PyOverflowError::new_err("budget epoch overflow")
            })?;
            state._budget_paused = false;
            state._operator_paused = false;
            state._operator_hold = false;
            state._pause_reason = None;
            state._pause_detail = None;
        }
        let mut ids = Vec::new();
        for (id, status) in owner.getattr("statuses")?.cast::<PyDict>()?.iter() {
            if status.eq("budget_paused")? {
                ids.push(id.extract::<String>()?);
            }
        }
        for id in &ids {
            session_records::runtime(owner, id)?
                .getattr("wake")?
                .call_method0("set")?;
        }
        Ok(ids)
    }

    fn log_release(count: usize) -> PyResult<()> {
        Python::attach(|py| {
            py.import("strix.core.agents")?
                .getattr("logger")?
                .call_method1("info", ("scan resumed; woke %d parked agent(s)", count))
                .map(|_| ())
        })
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
}

#[test]
fn stop_order_is_stable_and_a_corrupt_cycle_terminates() -> PyResult<()> {
    Python::attach(|py| {
        let parents = PyDict::new(py);
        for (id, parent) in [
            ("a", "root"),
            ("b", "root"),
            ("child", "a"),
            ("other", "outside"),
        ] {
            parents.set_item(id, parent)?;
        }
        assert_eq!(stop_order(&parents, "root")?, ["child", "a", "b", "root"]);
        parents.set_item("root", "child")?;
        assert_eq!(stop_order(&parents, "root")?, ["child", "a", "b", "root"]);
        Ok(())
    })
}

/// A hard spending cap takes precedence over reserved funds. Publish the
/// stopped status before propagating the matching policy exception.
#[pyfunction]
pub(super) async fn enforce_budget_stop(
    coordinator: Py<PyAny>,
    agent_id: String,
    context: Py<PyDict>,
) -> PyResult<bool> {
    let hard_stop = Python::attach(|py| -> PyResult<Option<bool>> {
        let owner = coordinator.bind(py);
        if owner.getattr("budget_stopped")?.is_truthy()? {
            return Ok(Some(true));
        }
        if !owner.getattr("reserve_stopped")?.is_truthy()? {
            return Ok(None);
        }
        Ok(Some(false))
    })?;
    let Some(hard_stop) = hard_stop else {
        return Ok(false);
    };
    if !hard_stop
        && Python::attach(|py| -> PyResult<bool> {
            Ok(context
                .bind(py)
                .call_method1("get", ("parent_id",))?
                .is_none())
        })?
    {
        return Ok(true);
    }
    await_sdk::wait(Python::attach(|py| {
        coordinator.call_method1(py, "set_status", (agent_id, "stopped"))
    })?)
    .await?;
    let (kind, message) = if hard_stop {
        ("BudgetExceededError", "scan budget reached")
    } else {
        (
            "SubagentBudgetReservedError",
            "scan reached the sub-agent budget reserve",
        )
    };
    Python::attach(|py| {
        Err(PyErr::from_value(
            py.import("strix.core.hooks")?
                .getattr(kind)?
                .call1((message,))?,
        ))
    })
}

#[test]
fn clearing_provider_detail_preserves_an_explicit_hold() {
    let mut state = BudgetState::new();
    state._hold_budget_locked();
    state._pause_reason = Some("quota".into());
    state._pause_detail = Some("limit".into());
    assert_eq!(state.take_provider_pause(), Some(true));
    assert!(state._pause_detail.is_none());
    assert!(state._operator_hold && state._budget_paused);
    assert_eq!(state.take_provider_pause(), None);
}
