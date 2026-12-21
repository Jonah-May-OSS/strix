//! Session bookkeeping shared with snapshot readers. Keep live references on
//! GC-visible Python objects and keep them out of the persisted schema.
use super::*;
use pyo3::types::{PyFrozenSet, PySet};

const TERMINAL: [&str; 4] = ["completed", "stopped", "crashed", "failed"];
const ACTIVE: [&str; 3] = ["running", "waiting", "budget_paused"];

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("TERMINAL_STATUSES", PyFrozenSet::new(py, TERMINAL)?)?;
    m.add("ACTIVE_STATUSES", PyFrozenSet::new(py, ACTIVE)?)?;
    // Preserve slots, equality and dataclasses.replace. A fresh event and
    // mailbox are required for every record, even before a loop is running.
    let dc = py.import("dataclasses")?;
    let fields = PyList::empty(py);
    for (name, ty) in [
        ("model", "str | None"),
        ("session", "Session | None"),
        ("task", "asyncio.Task[Any] | None"),
        ("stream", "Any | None"),
        ("interrupt_on_message", "bool"),
        ("resumable", "bool"),
        ("wake", "asyncio.Event"),
        ("mailbox", "list[dict[str, Any]]"),
        ("user_wake_required", "bool"),
    ] {
        let opts = PyDict::new(py);
        match name {
            "wake" => opts.set_item("default_factory", py.import("asyncio")?.getattr("Event")?)?,
            "mailbox" => opts.set_item("default_factory", py.get_type::<PyList>())?,
            "resumable" => opts.set_item("default", true)?,
            "interrupt_on_message" | "user_wake_required" => opts.set_item("default", false)?,
            _ => opts.set_item("default", py.None())?,
        }
        fields.append((name, ty, dc.call_method("field", (), Some(&opts))?))?;
    }
    let opts = PyDict::new(py);
    opts.set_item("module", "dataclasses")?;
    opts.set_item("slots", true)?;
    let record = dc.call_method("make_dataclass", ("AgentRuntime", fields), Some(&opts))?;
    record.setattr("__module__", "strix.core.agents")?;
    m.add_function(wrap_pyfunction!(cleanup_candidates, m)?)?;
    m.add_function(wrap_pyfunction!(status_of, m)?)?;
    m.add("AgentRuntime", record)
}

pub(super) fn initialize(owner: &Obj<'_>) -> PyResult<()> {
    let py = owner.py();
    for key in snapshot::MAPS.into_iter().chain(["metadata", "runtimes"]) {
        owner.setattr(key, PyDict::new(py))?;
    }
    for key in [
        "action_approvals",
        "_snapshot_path",
        "_extend_budget",
        "_set_budget_limit",
    ] {
        owner.setattr(key, py.None())?;
    }
    owner.setattr("_parent_notified", PySet::empty(py)?)?;
    owner.setattr("_lock", py.import("asyncio")?.call_method0("Lock")?)?;
    owner.setattr("is_shutting_down", false)?;
    owner.setattr("root_finish_tool", "finish_scan")
}

pub(super) fn runtime<'p>(owner: &Obj<'p>, id: &str) -> PyResult<Obj<'p>> {
    let records = owner.getattr("runtimes")?;
    let records = records.cast::<PyDict>()?;
    if let Some(record) = records.get_item(id)? {
        return Ok(record);
    }
    let value = owner
        .py()
        .import("strix.core.agents")?
        .call_method0("AgentRuntime")?;
    records.set_item(id, &value)?;
    Ok(value)
}

/// Read a single status without copying the full graph.
#[pyfunction]
async fn status_of(coordinator: Py<PyAny>, agent_id: String) -> PyResult<Py<PyAny>> {
    let lock = Python::attach(|py| coordinator.getattr(py, "_lock"))?;
    let _guard = async_lock::acquire(lock).await?;
    Python::attach(|py| {
        coordinator
            .getattr(py, "statuses")?
            .call_method1(py, "get", (agent_id,))
    })
}

pub(super) fn unreachable(owner: &Obj<'_>, id: &str, status: &Obj<'_>) -> PyResult<bool> {
    if status.is_none() || !TERMINAL.contains(&status.extract::<String>()?.as_str()) {
        return Ok(false);
    }
    let row = owner.getattr("runtimes")?.call_method1("get", (id,))?;
    Ok(!row.is_none() && !row.getattr("resumable")?.is_truthy()?)
}

/// Called under the coordinator lock. Settle pending human decisions before
/// notifying observers. An explicit error, including an empty one, wins.
pub(super) fn record_status(
    owner: &Obj<'_>,
    id: &str,
    status: &str,
    error: Option<&str>,
    notify: bool,
) -> PyResult<()> {
    owner.getattr("statuses")?.set_item(id, status)?;
    let approvals = owner.getattr("action_approvals")?;
    if !approvals.is_none() {
        if TERMINAL.contains(&status) {
            approvals.call_method1("block_pending", (id,))?;
        } else if status == "running" {
            approvals.call_method1("resume_agent", (id,))?;
        }
    }
    if let Some(text) = error {
        owner.getattr("errors")?.set_item(id, text)?;
    } else if status == "running" {
        owner
            .getattr("errors")?
            .call_method1("pop", (id, owner.py().None()))?;
    }
    if status == "running" {
        owner
            .getattr("_parent_notified")?
            .call_method1("discard", (id,))?;
    }
    let entry = runtime(owner, id)?;
    entry.setattr("user_wake_required", matches!(status, "failed" | "crashed"))?;
    if notify {
        entry.getattr("wake")?.call_method0("set")?;
    } else {
        // The caller already owns the turn. Clear the obsolete wait annotation
        // without posting a second notification.
        owner
            .getattr("wait_kinds")?
            .call_method1("pop", (id, owner.py().None()))?;
    }
    Ok(())
}

#[test]
fn independent_records_and_terminal_approval_cleanup() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "storage")?;
        register(&module)?;
        let first = module.call_method0("AgentRuntime")?;
        let other = module.call_method0("AgentRuntime")?;
        assert!(!first.getattr("mailbox")?.is(&other.getattr("mailbox")?));
        assert!(!first.getattr("wake")?.is(&other.getattr("wake")?));
        let owner = py.import("types")?.getattr("SimpleNamespace")?.call0()?;
        initialize(&owner)?;
        owner.getattr("runtimes")?.set_item("one", &first)?;
        let guard = py.import("unittest.mock")?.getattr("Mock")?.call0()?;
        owner.setattr("action_approvals", &guard)?;
        record_status(&owner, "one", "failed", Some("closed"), true)?;
        guard
            .getattr("block_pending")?
            .call_method1("assert_called_once_with", ("one",))?;
        assert!(first.getattr("user_wake_required")?.is_truthy()?);
        assert!(!other.getattr("wake")?.call_method0("is_set")?.is_truthy()?);
        assert!(owner.getattr("errors")?.get_item("one")?.eq("closed")?);
        Ok(())
    })
}

/// Select stopped child records for cleanup using one consistent view.
/// Keep active children and those with unread messages out of the result.
#[pyfunction]
async fn cleanup_candidates(coordinator: Py<PyAny>, agent_ids: Py<PyAny>) -> PyResult<Vec<String>> {
    let lock = Python::attach(|py| coordinator.getattr(py, "_lock"))?;
    let _guard = async_lock::acquire(lock).await?;
    Python::attach(|py| {
        let owner = coordinator.bind(py);
        let parents = owner.getattr("parent_of")?;
        let statuses = owner.getattr("statuses")?;
        let counts = owner.getattr("pending_counts")?;
        let mut children = Vec::new();
        for id in agent_ids.bind(py).try_iter()? {
            let id = id?;
            if parents.call_method1("get", (&id,))?.is_none() {
                continue;
            }
            let status = statuses
                .call_method1("get", (&id,))?
                .extract::<Option<String>>()?;
            if !status.is_some_and(|s| ACTIVE.contains(&s.as_str()))
                && !counts.call_method1("get", (&id,))?.is_truthy()?
            {
                children.push(id.extract()?);
            }
        }
        Ok(children)
    })
}
