//! Evidence collection and human review. No mutable queue borrow crosses a callback or an await.
use super::*;
use crate::approval_queue::ApprovalQueue;

fn api(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.core.action_approvals")
}

#[pyfunction]
pub(super) fn review_context<'p>(ctx: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = ctx.py();
    let inner = py
        .import("builtins")?
        .call_method1("getattr", (ctx, "context", ctx))?;
    Ok(inner
        .cast_into::<PyDict>()
        .unwrap_or_else(|_| PyDict::new(py)))
}

/// Parse an independent copy for review. The SDK still owns malformed
/// argument errors and receives the original input unchanged.
#[pyfunction]
pub(super) fn review_arguments<'p>(
    py: Python<'p>,
    tool: &str,
    raw_input: &Obj<'p>,
) -> PyResult<Option<Dict<'p>>> {
    let json = py.import("json")?;
    let parse = || -> PyResult<_> {
        let Ok(args) = json
            .call_method1("loads", (raw_input,))?
            .cast_into::<PyDict>()
        else {
            return Ok(None);
        };
        if tool == "call_mcp" {
            let nested = args.call_method1("get", ("arguments",))?;
            if nested.is_none() {
                args.set_item("arguments", PyDict::new(py))?;
            } else if nested.is_instance_of::<PyString>() {
                let text = nested.call_method0("strip")?;
                let value = if text.is_truthy()? {
                    json.call_method1("loads", (text,))?
                } else {
                    PyDict::new(py).into_any()
                };
                args.set_item("arguments", value)?;
            }
        }
        Ok(Some(args))
    };
    match parse() {
        Err(err)
            if err.is_instance_of::<pyo3::exceptions::PyValueError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyTypeError>(py) =>
        {
            Ok(None)
        }
        result => result,
    }
}

pub(super) fn configure(
    owner: &Bound<'_, ApprovalQueue>,
    settings: &Obj<'_>,
    sink: Option<&Obj<'_>>,
    default_model: Option<&str>,
) -> PyResult<()> {
    let py = owner.py();
    let opts = PyDict::new(py);
    opts.set_item("default_model", default_model)?;
    owner.setattr("settings", settings)?;
    owner.setattr(
        "judge",
        api(py)?.call_method("LlmJudge", (settings,), Some(&opts))?,
    )?;
    owner.setattr("event_sink", sink)?;
    owner.setattr("_pending", PyDict::new(py))?;
    owner.setattr("_checks", PyDict::new(py))?;
    owner.setattr("_stopped_agents", pyo3::types::PySet::empty(py)?)?;
    owner.setattr("_closed", false)
}

pub(super) fn start<'p>(
    owner: &Bound<'p, ApprovalQueue>,
    ctx: &Obj<'p>,
    tool: &str,
    args: &Dict<'p>,
) -> PyResult<Option<(Obj<'p>, String)>> {
    let py = owner.py();
    if !owner.getattr("settings")?.getattr("enabled")?.is_truthy()?
        || !api(py)?.getattr("ACTION_APPROVAL_TOOLS")?.contains(tool)?
    {
        return Ok(None);
    }
    let context = review_context(ctx)?;
    let agent = context
        .call_method1("get", ("agent_id", ""))?
        .str()?
        .to_string();
    if owner.getattr("_closed")?.is_truthy()?
        || owner.getattr("_stopped_agents")?.contains(&agent)?
    {
        return Ok(Some((py.None().into_bound(py), agent)));
    }
    let snapshot = py.import("copy")?.call_method1("deepcopy", (args,))?;
    let operation = owner.call_method1("_check", (context, tool, snapshot))?;
    let task = py
        .import("asyncio")?
        .call_method1("create_task", (operation,))?;
    owner.getattr("_checks")?.set_item(&task, &agent)?;
    Ok(Some((task, agent)))
}

// Drop also runs when asyncio cancels the Python-facing coroutine. The
// SDK bridge cancels the review task and Pending revokes unanswered votes.
struct ActiveCheck {
    owner: Py<ApprovalQueue>,
    task: Py<PyAny>,
}
impl Drop for ActiveCheck {
    fn drop(&mut self) {
        Python::attach(|py| {
            let owner = self.owner.bind(py);
            if let Err(err) = owner
                .getattr("_checks")
                .and_then(|checks| checks.call_method1("pop", (&self.task, py.None())))
            {
                err.write_unraisable(py, Some(owner.as_any()));
            }
        });
    }
}

pub(super) async fn review(
    owner: Py<ApprovalQueue>,
    ctx: Py<PyAny>,
    tool: String,
    args: Py<PyDict>,
) -> PyResult<Option<String>> {
    let started = Python::attach(|py| -> PyResult<_> {
        Ok(start(owner.bind(py), ctx.bind(py), &tool, args.bind(py))?
            .map(|(task, agent)| (task.unbind(), agent)))
    })?;
    let Some((task, agent)) = started else {
        return Ok(None);
    };
    let blocked = |py: Python<'_>, queue: &Py<ApprovalQueue>| {
        queue
            .call_method1(py, "_blocked", ("the agent or scan stopped",))?
            .extract::<Option<String>>(py)
    };
    if Python::attach(|py| task.is_none(py)) {
        return Python::attach(|py| blocked(py, &owner));
    }
    let active = ActiveCheck { owner, task };
    let result = await_sdk::wait(Python::attach(|py| active.task.clone_ref(py))).await;
    Python::attach(|py| match result {
        Ok(value) => value.extract(py),
        Err(err) => {
            let queue = active.owner.bind(py);
            if err.is_instance(py, &py.import("asyncio")?.getattr("CancelledError")?)
                && (queue.getattr("_closed")?.is_truthy()?
                    || queue.getattr("_stopped_agents")?.contains(agent)?)
            {
                return blocked(py, &active.owner);
            }
            Err(err)
        }
    })
}

#[pyfunction]
pub(super) async fn check_action(
    ctx: Py<PyAny>,
    tool_name: String,
    args: Py<PyDict>,
) -> PyResult<Option<String>> {
    let guard = Python::attach(|py| -> PyResult<_> {
        let coordinator = review_context(ctx.bind(py))?.call_method1("get", ("coordinator",))?;
        Ok(py
            .import("builtins")?
            .call_method1("getattr", (coordinator, "action_approvals", py.None()))?
            .unbind())
    })?;
    if Python::attach(|py| guard.is_none(py)) {
        return Ok(None);
    }
    let op = Python::attach(|py| guard.call_method1(py, "check", (ctx, tool_name, args)))?;
    let value = await_sdk::wait(op).await?;
    Python::attach(|py| value.extract(py))
}

async fn evidence(context: &Py<PyDict>, tool: &str, args: &Py<PyDict>) -> PyResult<Py<PyDict>> {
    let (state, files) = Python::attach(|py| -> PyResult<_> {
        let context = context.bind(py);
        let state = approval_review::approval_state(context, tool, args.bind(py))?;
        let files = if tool == "exec_command" {
            let session = context.call_method1("get", ("sandbox_session",))?;
            Some(
                api(py)?
                    .call_method1("command_files", (session, args))?
                    .unbind(),
            )
        } else {
            None
        };
        Ok((state.unbind(), files))
    })?;
    let files = match files {
        Some(op) => Some(await_sdk::wait(op).await?),
        None => None,
    };
    Python::attach(|py| {
        let complete = if let Some(pair) = files {
            let pair = pair.bind(py);
            approval_review::approval_files(
                state.bind(py),
                pair.get_item(0)?.cast()?,
                pair.get_item(1)?.cast()?,
            )?
        } else {
            None
        };
        let items = PyList::empty(py);
        items.append(args)?;
        items.append(complete)?;
        let options = PyDict::new(py);
        options.set_item("default", py.get_type::<PyString>())?;
        let data = py
            .import("json")?
            .call_method("dumps", (items,), Some(&options))?;
        let owned = api(py)?.call_method1("matching_test_objects", (data,))?;
        if owned.is_truthy()? {
            state.bind(py).set_item("registered_test_objects", owned)?;
        }
        Ok(state)
    })
}

// Cancelling the caller must revoke an unanswered request immediately.
// _settle is idempotent, including when a synchronous sink has already answered.
struct Pending {
    owner: Py<ApprovalQueue>,
    id: String,
    timer: Option<Py<PyAny>>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        Python::attach(|py| {
            if let Some(timer) = self.timer.take() {
                let _ = timer.call_method0(py, "cancel");
            }
            if let Err(err) =
                self.owner
                    .call_method1(py, "_settle", (&self.id, "blocked", py.None()))
            {
                err.write_unraisable(py, Some(self.owner.bind(py).as_any()));
            }
        })
    }
}

async fn ask(
    owner: Py<ApprovalQueue>,
    event: Py<PyDict>,
    reason: String,
) -> PyResult<Option<String>> {
    let (id, future) = Python::attach(|py| {
        owner
            .call_method1(py, "_request", (&event,))?
            .extract::<(String, Py<PyAny>)>(py)
    })?;
    let mut pending = Pending {
        owner,
        id,
        timer: None,
    };
    let shield = Python::attach(|py| -> PyResult<_> {
        let queue = pending.owner.bind(py);
        let timeout = queue.getattr("settings")?.getattr("timeout_seconds")?;
        let aio = py.import("asyncio")?;
        let timer = aio.call_method0("get_running_loop")?.call_method1(
            "call_later",
            (
                timeout,
                queue.getattr("_settle")?,
                &pending.id,
                "timed_out",
                py.None(),
            ),
        )?;
        pending.timer = Some(timer.unbind());
        Ok(aio.call_method1("shield", (future,))?.unbind())
    })?;
    let decision = await_sdk::wait(shield).await?;
    Python::attach(|py| {
        pending
            .owner
            .call_method1(py, "_decision_message", (decision, event, reason))?
            .extract(py)
    })
}

pub(super) async fn check(
    owner: Py<ApprovalQueue>,
    context: Py<PyDict>,
    tool: String,
    args: Py<PyDict>,
) -> PyResult<Option<String>> {
    let state = evidence(&context, &tool, &args).await?;
    let cut = Python::attach(|py| {
        args.bind(py)
            .call_method1("get", ("body_truncated",))?
            .is_truthy()
    })?;
    let verdict = if cut {
        None
    } else {
        let op = Python::attach(|py| owner.call_method1(py, "_evaluate", (&state,)))?;
        Some(await_sdk::wait(op).await?)
    };
    let (event, reason, result) = Python::attach(|py| {
        owner
            .call_method1(py, "_review_event", (context, state, verdict))?
            .extract::<(Py<PyDict>, Option<String>, Option<String>)>(py)
    })?;
    match reason {
        Some(reason) => ask(owner, event, reason).await,
        None => Ok(result),
    }
}

#[test]
fn review_only_decodes_nested_arguments_for_the_matching_schema() -> PyResult<()> {
    Python::attach(|py| {
        let parse = |name: &str, text: &str| review_arguments(py, name, &PyString::new(py, text));
        let nested = r#"{"arguments":"{\"flag\":true}"}"#;
        let review = parse("call_mcp", nested)?.unwrap();
        assert!(review
            .get_item("arguments")?
            .unwrap()
            .get_item("flag")?
            .is_truthy()?);
        assert!(parse("other", nested)?
            .unwrap()
            .get_item("arguments")?
            .unwrap()
            .is_instance_of::<PyString>());
        for input in ["[]", "invalid", r#"{"arguments":"["}"#] {
            assert!(parse("call_mcp", input)?.is_none());
        }
        Ok(())
    })
}
