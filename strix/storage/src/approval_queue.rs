//! Synchronous human-review decisions. Review lifetimes live in review_lifecycle. No borrow of the queue spans a sink callback.
use super::*;
use pyo3::types::PyTuple;

#[pyclass(subclass, module = "strix.storage")]
pub(super) struct ApprovalQueue;

#[pyfunction(signature=(owner,settings,*,event_sink=None,default_model=None))]
fn init_guard(
    owner: &Bound<'_, ApprovalQueue>,
    settings: &Obj<'_>,
    event_sink: Option<&Obj<'_>>,
    default_model: Option<&str>,
) -> PyResult<()> {
    review_lifecycle::configure(owner, settings, event_sink, default_model)
}

#[pyfunction(signature=(owner,settings,*,default_model=None))]
fn init_policy(owner: &Obj<'_>, settings: &Obj<'_>, default_model: Option<&str>) -> PyResult<()> {
    owner.setattr("settings", settings)?;
    owner.setattr("default_model", default_model)
}

#[pyfunction]
fn init_failure(owner: &Obj<'_>, error: &Obj<'_>, model: &Obj<'_>) -> PyResult<()> {
    owner
        .py()
        .get_type::<pyo3::exceptions::PyException>()
        .call_method1("__init__", (owner,))?;
    owner.setattr("error", error)?;
    owner.setattr("model", model)
}

/// Ordinary subclasses retain GC tracking for callbacks, pending tasks and
/// exception cycles. Loading storage never imports the provider SDK.
pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<ApprovalQueue>()?;
    m.add(
        "ACTION_APPROVAL_TOOLS",
        pyo3::types::PyFrozenSet::new(
            py,
            [
                "exec_command",
                "write_stdin",
                "repeat_request",
                "call_mcp",
                "apply_patch",
            ],
        )?,
    )?;
    m.add(
        "CATEGORIES",
        pyo3::types::PyFrozenSet::new(
            py,
            ["deletes_data", "changes_target", "disrupts_service", "safe"],
        )?,
    )?;
    m.add_function(wrap_pyfunction!(isolate_review_timeout, m)?)?;
    let partial = py.import("functools")?.getattr("partialmethod")?;
    for (name, base, initializer, doc) in [
        (
            "ActionApprovalGuard",
            py.get_type::<ApprovalQueue>(),
            wrap_pyfunction!(init_guard, m)?,
            "One run's pending approvals and synchronous event sink.",
        ),
        (
            "ReviewPolicy",
            py.import("builtins")?
                .getattr("object")?
                .cast_into::<pyo3::types::PyType>()?,
            wrap_pyfunction!(init_policy, m)?,
            "Settings and default model for the approval judge.",
        ),
        (
            "_JudgeModelError",
            py.get_type::<pyo3::exceptions::PyException>(),
            wrap_pyfunction!(init_failure, m)?,
            "Review failure with the original exception and model.",
        ),
    ] {
        let attrs = PyDict::new(py);
        attrs.set_item(
            "__module__",
            if name == "ReviewPolicy" {
                "strix.storage"
            } else {
                "strix.core.action_approvals"
            },
        )?;
        attrs.set_item("__doc__", doc)?;
        attrs.set_item("__init__", partial.call1((initializer,))?)?;
        m.add(name, base.get_type().call1((name, (&base,), attrs))?)?;
    }
    Ok(())
}

/// Approval time is outside the execution deadline. Copy only constructor
/// fields and leave the original untouched if construction fails.
#[pyfunction]
fn isolate_review_timeout<'p>(tool: &Obj<'p>, class: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = tool.py();
    let options = PyDict::new(py);
    for field in py
        .import("dataclasses")?
        .call_method1("fields", (class,))?
        .try_iter()?
    {
        let field = field?;
        if field.getattr("init")?.is_truthy()? {
            let key = field.getattr("name")?.cast_into::<PyString>()?;
            options.set_item(&key, tool.getattr(&key)?)?;
        }
    }
    let original = class.call((), Some(&options))?;
    tool.setattr("timeout_seconds", py.None())?;
    Ok(original)
}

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

type ReviewResult<'p> = (Dict<'p>, Option<String>, Option<String>);

fn approval_id(py: Python<'_>) -> PyResult<String> {
    py.import("uuid")?.call_method0("uuid4")?.str()?.extract()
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

    #[staticmethod]
    fn _blocked(reason: &str) -> String {
        format!("Blocked by action approvals ({reason}): this action did not run. Do not retry it; find a non-destructive way to continue.")
    }

    /// Return the audit event, a reason requiring human review, or a final block.
    /// Missing verdicts always fail closed. Incomplete bodies can only be
    /// cleared by a person, never by a model or an inherited timeout policy.
    #[pyo3(signature=(context,state,verdict))]
    fn _review_event<'p>(
        slf: &Bound<'p, Self>,
        context: &Dict<'p>,
        state: &Dict<'p>,
        verdict: Option<(Obj<'p>, String, Option<String>)>,
    ) -> PyResult<ReviewResult<'p>> {
        let py = slf.py();
        let event = PyDict::new(py);
        let args = state
            .as_any()
            .get_item("arguments")?
            .cast_into::<PyDict>()?;
        let tool = state.as_any().get_item("tool")?.extract::<String>()?;
        let cut = args.call_method1("get", ("body_truncated",))?.is_truthy()?;
        // The public JSON parser requires a boolean. Preserve the original
        // truth test for injected in-process reviewers as well.
        let verdict = verdict
            .map(|(risk, category, reason)| risk.is_truthy().map(|risky| (risky, category, reason)))
            .transpose()?;
        let unassessed = !cut && verdict.is_none();
        let (risky, category, explanation) = if cut {
            (
                true,
                "changes_target".into(),
                Some("The request body is too long to check in full.".into()),
            )
        } else {
            verdict.unwrap_or_else(|| {
                (
                    true,
                    "not_assessed".into(),
                    Some("the approval judge could not assess the action".into()),
                )
            })
        };
        let id = context.call_method1("get", ("agent_id", ""))?.str()?;
        let coordinator = context.call_method1("get", ("coordinator",))?;
        let names = py
            .import("builtins")?
            .call_method1("getattr", (coordinator, "names", PyDict::new(py)))?;
        let mode = slf.getattr("settings")?.getattr("mode")?;
        event.set_item("type", "checked")?;
        event.set_item("approval_id", py.None())?;
        event.set_item("agent_id", &id)?;
        event.set_item("agent_name", names.call_method1("get", (&id, &id))?)?;
        event.set_item("tool", &tool)?;
        event.set_item("summary", approval::approval_summary(&tool, &args)?)?;
        event.set_item("arguments", args)?;
        event.set_item("truncated", cut)?;
        event.set_item("risky", risky)?;
        event.set_item("category", &category)?;
        event.set_item("reason", &explanation)?;
        event.set_item("mode", &mode)?;
        event.set_item("expires_at", py.None())?;
        event.set_item("decision", "allowed")?;
        event.set_item("decided_by", py.None())?;
        event.set_item("created_at", clock(py)?.call_method0("isoformat")?)?;
        if !risky {
            emit(slf, &event, "checked", None)?;
            return Ok((event, None, None));
        }
        let reason = explanation
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| category.replace('_', " "));
        if unassessed || mode.eq("auto")? {
            event.set_item("approval_id", approval_id(py)?)?;
            let fields = PyDict::new(py);
            fields.set_item("decision", "blocked")?;
            fields.set_item("decided_by", "strix")?;
            for kind in ["checked", "blocked"] {
                emit(slf, &event, kind, Some(&fields))?;
            }
            return Ok((event, None, Some(Self::_blocked(&reason))));
        }
        Ok((event, Some(reason), None))
    }

    fn _decision_message(
        slf: &Bound<'_, Self>,
        decision: &str,
        event: &Dict<'_>,
        reason: &str,
    ) -> PyResult<Option<String>> {
        if allowed(slf, decision, event)? {
            return Ok(None);
        }
        let detail = match decision {
            "denied" => format!("denied by a person; {reason}"),
            "timed_out" => {
                let seconds = slf.getattr("settings")?.getattr("timeout_seconds")?;
                let minutes = seconds
                    .call_method1("__truediv__", (60,))?
                    .call_method1("__format__", ("g",))?;
                format!("no answer within {minutes} minutes; {reason}")
            }
            _ => "the agent or scan stopped".into(),
        };
        Ok(Some(Self::_blocked(&detail)))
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

    async fn check(
        slf: Py<Self>,
        ctx: Py<PyAny>,
        tool_name: String,
        args: Py<PyDict>,
    ) -> PyResult<Option<String>> {
        review_lifecycle::review(slf, ctx, tool_name, args).await
    }

    async fn _evaluate(slf: Py<Self>, state: Py<PyDict>) -> PyResult<Py<PyAny>> {
        approval_judge::evaluate_approval(slf.into_any(), state).await
    }

    async fn _check(
        slf: Py<Self>,
        context: Py<PyDict>,
        tool: String,
        args: Py<PyDict>,
    ) -> PyResult<Option<String>> {
        review_lifecycle::check(slf, context, tool, args).await
    }

    fn _request<'p>(slf: &Bound<'p, Self>, event: &Dict<'p>) -> PyResult<(String, Obj<'p>)> {
        let py = slf.py();
        let id = approval_id(py)?;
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

#[test]
fn review_timeout_copy_preserves_the_sdk_deadline() -> PyResult<()> {
    Python::attach(|py| {
        let dc = py.import("dataclasses")?;
        let fields = PyList::new(py, ["timeout_seconds", "label"])?;
        let opts = PyDict::new(py);
        opts.set_item("module", "dataclasses")?;
        let class = dc.call_method("make_dataclass", ("Tool", fields), Some(&opts))?;
        let wrapped = class.call1((7, "sample"))?;
        let original = isolate_review_timeout(&wrapped, &class)?;
        assert!(wrapped.getattr("timeout_seconds")?.is_none());
        assert!(original.getattr("timeout_seconds")?.eq(7)?);
        assert!(original.getattr("label")?.eq("sample")?);
        assert!(isolate_review_timeout(&original, &py.None().into_bound(py)).is_err());
        assert!(original.getattr("timeout_seconds")?.eq(7)?);
        Ok(())
    })
}
