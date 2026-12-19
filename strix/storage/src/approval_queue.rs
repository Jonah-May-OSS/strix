//! Synchronous human-review decisions. Python owns the asyncio tasks and
//! awaits each future. No borrow of the queue spans a sink callback.
use super::*;
use pyo3::types::PyTuple;

#[pyclass(subclass, module = "strix.storage")]
pub(super) struct ApprovalQueue;

fn clock(py: Python<'_>) -> PyResult<Obj<'_>> {
    let dt = py.import("datetime")?;
    dt.getattr("datetime")?
        .call_method1("now", (dt.getattr("UTC")?,))
}

fn truncated(event: &Obj<'_>) -> PyResult<bool> {
    event.call_method1("get", ("truncated",))?.is_truthy()
}

fn allowed(guard: &Obj<'_>, decision: &str, event: &Obj<'_>) -> PyResult<bool> {
    Ok(decision == "approved"
        || (decision == "timed_out"
            && guard
                .getattr("settings")?
                .getattr("on_timeout")?
                .eq("allow")?
            && !truncated(event)?))
}

fn emit(guard: &Obj<'_>, event: &Dict<'_>, kind: &str, fields: Option<&Dict<'_>>) -> PyResult<()> {
    let py = guard.py();
    if let Err(err) = approval::emit_approval(&guard.getattr("event_sink")?, event, kind, fields) {
        if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
            return Err(err);
        }
        let options = PyDict::new(py);
        options.set_item("exc_info", err.value(py))?;
        py.import("logging")?
            .call_method1("getLogger", ("strix.core.action_approvals",))?
            .call_method(
                "exception",
                ("Action approval event sink failed",),
                Some(&options),
            )?;
    }
    Ok(())
}

fn settle(guard: &Obj<'_>, id: &str, decision: &str, by: Option<&str>) -> PyResult<bool> {
    // Remove before publishing. A sink may synchronously try to resolve again.
    let py = guard.py();
    let item = guard
        .getattr("_pending")?
        .call_method1("pop", (id, py.None()))?;
    if item.is_none() {
        return Ok(false);
    }
    let future = item.getattr("future")?;
    if future.call_method0("done")?.is_truthy()? {
        return Ok(false);
    }
    future.call_method1("set_result", (decision,))?;
    let event = item.getattr("event")?.cast_into::<PyDict>()?;
    let fields = PyDict::new(py);
    fields.set_item("decision", decision)?;
    fields.set_item("decided_by", by)?;
    emit(guard, &event, "resolved", Some(&fields))?;
    fields.set_item(
        "decision",
        if allowed(guard, decision, &event)? {
            "allowed"
        } else {
            "blocked"
        },
    )?;
    emit(guard, &event, "checked", Some(&fields))?;
    Ok(true)
}

#[pymethods]
impl ApprovalQueue {
    // The Python subclass owns configuration, tasks and the pending dictionary.
    #[new]
    #[pyo3(signature=(*_args,**_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Dict<'_>>) -> Self {
        Self
    }

    #[pyo3(signature=(event,event_type,**fields))]
    fn _emit(
        slf: &Bound<'_, Self>,
        event: &Dict<'_>,
        event_type: &str,
        fields: Option<&Dict<'_>>,
    ) -> PyResult<()> {
        emit(slf, event, event_type, fields)
    }

    fn pending<'p>(slf: &Bound<'p, Self>) -> PyResult<Vec<Obj<'p>>> {
        approval::pending_approvals(slf.getattr("_pending")?.cast()?)
    }

    #[pyo3(signature=(approval_id,approved,decided_by=None))]
    fn resolve(
        slf: &Bound<'_, Self>,
        approval_id: &str,
        approved: bool,
        decided_by: Option<&str>,
    ) -> PyResult<bool> {
        let item = slf
            .getattr("_pending")?
            .call_method1("get", (approval_id,))?;
        if item.is_none() {
            return Ok(false);
        }
        // A refusal remains final even after the deadline. Never accept a
        // positive decision on incomplete text.
        if !approved {
            return settle(slf, approval_id, "denied", decided_by);
        }
        let event = item.getattr("event")?;
        if truncated(&event)? {
            return Ok(false);
        }
        let now = clock(slf.py())?;
        let expires = now
            .get_type()
            .call_method1("fromisoformat", (event.get_item("expires_at")?,))?;
        if now.ge(expires)? {
            settle(slf, approval_id, "timed_out", None)?;
            return Ok(false);
        }
        settle(slf, approval_id, "approved", decided_by)
    }

    fn _settle(
        slf: &Bound<'_, Self>,
        approval_id: &str,
        decision: &str,
        decided_by: Option<&str>,
    ) -> PyResult<bool> {
        settle(slf, approval_id, decision, decided_by)
    }

    fn _allowed(slf: &Bound<'_, Self>, decision: &str, event: &Dict<'_>) -> PyResult<bool> {
        allowed(slf, decision, event)
    }

    fn resume_agent(slf: &Bound<'_, Self>, agent_id: &str) -> PyResult<()> {
        slf.getattr("_stopped_agents")?
            .call_method1("discard", (agent_id,))?;
        Ok(())
    }

    #[pyo3(signature=(agent_id=None))]
    fn block_pending(slf: &Bound<'_, Self>, agent_id: Option<&str>) -> PyResult<()> {
        if let Some(id) = agent_id {
            slf.getattr("_stopped_agents")?.call_method1("add", (id,))?;
        } else {
            slf.setattr("_closed", true)?;
        }
        let pending = slf.getattr("_pending")?.cast_into::<PyDict>()?;
        for pair in pending.items().iter() {
            let (id, item) = pair.extract::<(String, Obj<'_>)>()?;
            if agent_id.is_none() || item.getattr("event")?.get_item("agent_id")?.eq(agent_id)? {
                settle(slf, &id, "blocked", None)?;
            }
        }
        let checks = slf.getattr("_checks")?.cast_into::<PyDict>()?;
        for pair in checks.items().iter() {
            if agent_id.is_none() || pair.get_item(1)?.eq(agent_id)? {
                pair.get_item(0)?.call_method0("cancel")?;
            }
        }
        Ok(())
    }

    fn _request<'p>(slf: &Bound<'p, Self>, event: &Dict<'p>) -> PyResult<(String, Obj<'p>)> {
        let py = slf.py();
        let id = py
            .import("uuid")?
            .call_method0("uuid4")?
            .str()?
            .extract::<String>()?;
        let args = PyDict::new(py);
        args.set_item(
            "seconds",
            slf.getattr("settings")?.getattr("timeout_seconds")?,
        )?;
        let wait = py
            .import("datetime")?
            .call_method("timedelta", (), Some(&args))?;
        event.set_item("type", "requested")?;
        event.set_item("approval_id", &id)?;
        event.set_item("decision", "pending")?;
        event.set_item(
            "expires_at",
            clock(py)?.add(wait)?.call_method0("isoformat")?,
        )?;
        let future = py
            .import("asyncio")?
            .call_method0("get_running_loop")?
            .call_method0("create_future")?;
        let item = PyDict::new(py);
        item.set_item("event", event)?;
        item.set_item("future", &future)?;
        let request = py
            .import("types")?
            .call_method("SimpleNamespace", (), Some(&item))?;
        slf.getattr("_pending")?.set_item(&id, request)?;
        emit(slf, event, "requested", None)?;
        Ok((id, future))
    }
}

#[test]
fn partial_review_cannot_inherit_permission_on_timeout() -> PyResult<()> {
    Python::attach(|py| {
        let namespace = py.import("types")?.getattr("SimpleNamespace")?;
        let guard = namespace.call0()?;
        let settings = namespace.call0()?;
        settings.setattr("on_timeout", "allow")?;
        guard.setattr("settings", &settings)?;
        let event = PyDict::new(py);
        event.set_item("truncated", true)?;
        assert!(!allowed(&guard, "timed_out", &event)?);
        event.set_item("truncated", false)?;
        assert!(allowed(&guard, "timed_out", &event)?);
        for decision in ["denied", "blocked", "pending"] {
            assert!(!allowed(&guard, decision, &event)?);
        }
        settings.setattr("on_timeout", "block")?;
        assert!(!allowed(&guard, "timed_out", &event)?);
        Ok(())
    })
}

#[test]
fn resolution_is_single_use_and_preserves_the_request() -> PyResult<()> {
    Python::attach(|py| {
        let namespace = py.import("types")?.getattr("SimpleNamespace")?;
        let guard = namespace.call0()?;
        let pending = PyDict::new(py);
        let events = PyList::empty(py);
        guard.setattr("_pending", &pending)?;
        guard.setattr("event_sink", events.getattr("append")?)?;
        let item = namespace.call0()?;
        let event = PyDict::new(py);
        event.set_item("decision", "pending")?;
        let future = py.import("concurrent.futures")?.call_method0("Future")?;
        item.setattr("future", &future)?;
        item.setattr("event", &event)?;
        pending.set_item("sample", item)?;
        assert!(settle(&guard, "sample", "denied", Some("reviewer"))?);
        assert!(!settle(&guard, "sample", "approved", None)?);
        assert!(future.call_method0("result")?.eq("denied")?);
        assert_eq!(events.len(), 2);
        assert!(events.get_item(0)?.get_item("decided_by")?.eq("reviewer")?);
        assert!(events.get_item(1)?.get_item("decision")?.eq("blocked")?);
        assert!(event.as_any().get_item("decision")?.eq("pending")?);
        Ok(())
    })
}
