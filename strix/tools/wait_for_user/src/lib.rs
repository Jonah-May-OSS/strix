//! Human pause control. A pause carries no message of its own, and must
//! never park a headless session or change a stopped session's state.
#[path = "../../../async_lock.rs"]
mod async_lock;
#[path = "../../../await_sdk.rs"]
mod await_sdk;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
type Object = Py<PyAny>;
type Obj<'p> = Bound<'p, PyAny>;

const DESCRIPTION: &str = r###"Hand control to the user and wait for their reply.

This is the ONLY way to yield to the user. It carries no text: everything
you write as plain text is already shown to the user, so write your reply
first, as plain text, then call this to stop and wait. Never restate in
any form what you have already written.

Call it when you have nothing to do until the user replies — you answered
their question, you need a decision or a credential only they can give,
or you finished a chunk of work and want direction. You resume exactly
where you left off when they reply, with everything you have done so far
intact.

Do NOT call it to narrate progress or to think out loud: plain text is
shown to the user as you work, so say whatever you like mid-task without
stopping. Every call costs the user their attention.

Not for these:

- **Waiting on another agent** (a child's report, a peer's reply) —
  use ``wait_for_agents``.
- **Ending the engagement** — use ``finish_scan`` (root) or
  ``agent_finish`` (subagent). Those are terminal; this is a pause."###;

enum Outcome {
    Missing,
    Unattended,
    Stopped,
    Arrived(usize),
    Waiting,
}

impl Outcome {
    fn json(self, py: Python<'_>) -> PyResult<String> {
        let data = PyDict::new(py);
        data.set_item("success", !matches!(self, Self::Missing | Self::Unattended))?;
        match self {
            Self::Missing => {
                data.set_item("error", "Agent coordinator or agent_id missing in context")?
            }
            Self::Unattended => data.set_item(
                "error",
                concat!(
                    "No user is attached to an autonomous run. Keep working, and call ",
                    "finish_scan (root) or agent_finish (subagent) when the task is done."
                ),
            )?,
            Self::Stopped => data.set_item("wait_outcome", "stopped")?,
            Self::Arrived(n) => {
                data.set_item("wait_outcome", "message_arrived")?;
                data.set_item("pending_messages", n)?;
                data.set_item(
                    "note",
                    "The user had already sent a new message; keep going.",
                )?;
            }
            Self::Waiting => {
                data.set_item("wait_outcome", "waiting")?;
                data.set_item("note", "Parked until the user responds.")?;
            }
        }
        py.import("json")?.call_method1("dumps", (data,))?.extract()
    }
}

#[pyfunction]
fn _ctx<'p>(ctx: &Obj<'p>) -> PyResult<Bound<'p, PyDict>> {
    Ok(ctx
        .getattr("context")?
        .cast_into::<PyDict>()
        .unwrap_or_else(|_| PyDict::new(ctx.py())))
}

async fn pause(ctx: Object) -> PyResult<Outcome> {
    let (owner, id, interactive) = Python::attach(|py| -> PyResult<_> {
        let m = py.import("strix.tools.wait_for_user.tool")?;
        let context = m.call_method1("_ctx", (ctx,))?;
        Ok((
            m.call_method1("coordinator_from_context", (&context,))?
                .unbind(),
            context.call_method1("get", ("agent_id",))?.unbind(),
            context
                .call_method1("get", ("interactive", false))?
                .is_truthy()?,
        ))
    })?;
    if Python::attach(|py| owner.is_none(py) || id.is_none(py)) {
        return Ok(Outcome::Missing);
    }
    if !interactive {
        return Ok(Outcome::Unattended);
    }
    {
        let lock = Python::attach(|py| owner.getattr(py, "_lock"))?;
        let _guard = async_lock::acquire(lock).await?;
        if Python::attach(|py| {
            owner
                .bind(py)
                .getattr("statuses")?
                .call_method1("get", (&id,))?
                .eq("stopped")
        })? {
            return Ok(Outcome::Stopped);
        }
    }
    // Pending human input takes precedence over parking. Do not hold
    // the status lock while draining the mailbox or publishing changes.
    let op = Python::attach(|py| owner.call_method1(py, "consume_pending", (&id,)))?;
    let pending = await_sdk::wait(op).await?;
    let count = Python::attach(|py| pending.bind(py).get_item(0)?.extract::<usize>())?;
    let update = Python::attach(|py| {
        if count > 0 {
            owner.call_method1(py, "mark_running", (&id,))
        } else {
            let opts = PyDict::new(py);
            opts.set_item("wait_kind", "user")?;
            owner
                .bind(py)
                .call_method("park_waiting", (&id,), Some(&opts))
                .map(Bound::unbind)
        }
    })?;
    await_sdk::wait(update).await?;
    Ok(if count > 0 {
        Outcome::Arrived(count)
    } else {
        Outcome::Waiting
    })
}

#[pyfunction]
async fn dispatch(_name: String, ctx: Object, _fields: Object) -> PyResult<String> {
    let result = pause(ctx).await?;
    Python::attach(|py| result.json(py))
}

#[pymodule(gil_used = true)]
fn wait_for_user(parent: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = parent.py();
    let name = "strix.tools.wait_for_user.tool";
    let m = PyModule::new(py, name)?;
    m.setattr("__package__", parent.name()?)?;
    m.add(
        "coordinator_from_context",
        py.import("strix.core.agents")?
            .getattr("coordinator_from_context")?,
    )?;
    m.add_function(wrap_pyfunction!(_ctx, &m)?)?;
    let options = PyDict::new(py);
    options.set_item("timeout", py.None())?;
    let tool = py.import("strix.tools._record_tool")?.call_method(
        "record_tool",
        (
            "wait_for_user",
            DESCRIPTION,
            PyList::empty(py),
            wrap_pyfunction!(dispatch, &m)?,
        ),
        Some(&options),
    )?;
    m.add("wait_for_user", &tool)?;
    parent.add("wait_for_user", tool)?;
    parent.add("__all__", vec!["wait_for_user"])?;
    parent.add("tool", &m)?;
    py.import("sys")?.getattr("modules")?.set_item(name, m)
}

#[test]
fn human_pause_outcomes_never_duplicate_user_visible_text() -> PyResult<()> {
    Python::attach(|py| {
        for (outcome, success) in [
            (Outcome::Missing, false),
            (Outcome::Unattended, false),
            (Outcome::Stopped, true),
            (Outcome::Waiting, true),
            (Outcome::Arrived(3), true),
        ] {
            let data = py
                .import("json")?
                .call_method1("loads", (outcome.json(py)?,))?;
            assert!(data.get_item("success")?.eq(success)?);
            assert!(!data.contains("message")?);
            assert_eq!(data.contains("error")?, !success);
            assert_eq!(data.contains("wait_outcome")?, success);
            if data
                .call_method1("get", ("wait_outcome",))?
                .eq("message_arrived")?
            {
                assert!(data.get_item("pending_messages")?.eq(3)?);
            }
        }
        Ok(())
    })
}
