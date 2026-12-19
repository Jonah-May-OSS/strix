#[path = "../../record_bindings.rs"]
mod bindings;
use bindings::*;
use pyo3::{prelude::*, types::PyDict};

fn init(m: &Module<'_>) -> PyResult<()> {
    let storage = m.getattr("storage")?;
    for name in [
        "VALID_PRIORITIES",
        "VALID_STATUSES",
        "_normalize_priority",
        "_coerce_priority",
        "_normalize_todo_ids",
        "_normalize_bulk_updates",
        "_normalize_bulk_todos",
        "_apply_single_update",
    ] {
        m.add(name, storage.getattr(name)?)?;
    }
    m.add("_todos_storage", m.getattr("_store")?.getattr("records")?)
}

#[pyfunction(pass_module)]
fn dispatch<'p>(
    m: &Module<'p>,
    name: &str,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let storage = m.getattr("storage")?;
    let store = m.getattr("_store")?;
    let (operation, key) = match name {
        "list_todos" => {
            return store.call_method(
                "todos",
                (ctx, storage.getattr("todo_listing")?),
                Some(fields),
            )
        }
        "create_todo" => {
            fields.set_item("new_uuid", m.getattr("uuid")?.getattr("uuid4")?)?;
            ("create_todos", "todos")
        }
        "update_todo" => ("update_todos", "updates"),
        "mark_todo_done" | "mark_todo_pending" | "delete_todo" => {
            let status = match name {
                "mark_todo_done" => Some("done"),
                "mark_todo_pending" => Some("pending"),
                _ => None,
            };
            fields.set_item("new_status", status)?;
            ("change_todos", "todo_ids")
        }
        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_owned())),
    };
    let value = fields.call_method1("pop", (key,))?;
    store.call_method(
        "todos",
        (ctx, storage.getattr(operation)?, value),
        Some(fields),
    )
}

#[pymodule(gil_used = true)]
fn todo(parent: &Module<'_>) -> PyResult<()> {
    let m = setup(parent, "todos")?;
    init(&m)?;
    expose(
        &m,
        "create_todo",
        &[("todos", Field::Required)],
        r##"Create one or many todos for the current agent.

Always pass a list, even for a single todo (wrap it in a one-item array).

Each agent (including subagents) has its **own private todo list** —
your todos don't leak to other agents and vice versa.

When to use:

- Planning multi-step assessments with parallel workstreams.
- Tracking work you'll come back to later.
- Breaking down complex scopes (per-endpoint, per-target, per-vuln-class).

When NOT to use:

- Simple linear workflows where progress is obvious.
- Single quick task — just do it.

Args:
    todos: JSON array of todo objects. For one todo, pass a one-item
        list. Each object's fields:

        - ``title`` (str, **required**): short actionable title,
          e.g. ``"Test /api/admin for IDOR"``.
        - ``description`` (str, optional): extra context or
          acceptance criteria.
        - ``priority`` (str, optional): one of ``"low"`` /
          ``"normal"`` / ``"high"`` / ``"critical"``. Anything else,
          including omitting it, falls back to ``"normal"`` rather
          than failing.

        Example: ``[{"title": "Probe /admin", "priority": "high"},
        {"title": "Check JWT alg=none"}]``.

    A title already on the list, or repeated within this call, is
    skipped rather than duplicated; skipped titles come back under
    ``skipped``."##,
    )?;
    expose(
        &m,
        "list_todos",
        &[
            ("status", Field::OptionalText),
            ("priority", Field::OptionalText),
        ],
        r##"List the current agent's todos, sorted by status then priority.

Sort order: status (done → in_progress → pending), then priority
within each status (critical → high → normal → low).

Args:
    status: Filter — ``"pending"`` / ``"in_progress"`` / ``"done"``.
    priority: Filter — ``"low"`` / ``"normal"`` / ``"high"`` /
        ``"critical"``."##,
    )?;
    expose(
        &m,
        "update_todo",
        &[("updates", Field::Required)],
        r##"Update one or many todos.

Always pass a list, even for a single update (wrap it in a one-item
array).

For toggling status only, prefer the dedicated ``mark_todo_done`` /
``mark_todo_pending`` tools — they're simpler and accept the same
list-of-ids form.

Args:
    updates: JSON array of update objects. For one update, pass a
        one-item list. Each object's fields:

        - ``todo_id`` (str, **required**): ID returned by
          ``create_todo``.
        - ``title`` (str, optional): new title.
        - ``description`` (str, optional): new description (empty
          string clears it).
        - ``priority`` (str, optional): one of ``"low"`` /
          ``"normal"`` / ``"high"`` / ``"critical"``.
        - ``status`` (str, optional): one of ``"pending"`` /
          ``"in_progress"`` / ``"done"``.

        Omitted fields stay unchanged. Example:
        ``[{"todo_id": "abc", "status": "in_progress",
        "priority": "high"}]``."##,
    )?;
    expose(
        &m,
        "mark_todo_done",
        &[("todo_ids", Field::Required)],
        r##"Mark one or many todos as done.

Always pass a list, even for a single ID (wrap it in a one-item array).

Args:
    todo_ids: JSON array of todo IDs to mark done. For one todo,
        pass a one-item list."##,
    )?;
    expose(
        &m,
        "mark_todo_pending",
        &[("todo_ids", Field::Required)],
        r##"Reset one or many todos to pending (e.g., to retry a failed task).

Always pass a list, even for a single ID (wrap it in a one-item array).

Args:
    todo_ids: JSON array of todo IDs to reset to pending. For one
        todo, pass a one-item list."##,
    )?;
    expose(
        &m,
        "delete_todo",
        &[("todo_ids", Field::Required)],
        r##"Delete one or many todos. Removes them entirely (no soft-delete).

Always pass a list, even for a single ID (wrap it in a one-item array).

Args:
    todo_ids: JSON array of todo IDs to delete. For one todo, pass
        a one-item list."##,
    )?;
    publish(parent, &m)
}

#[test]
fn sdk_round_trip() -> PyResult<()> {
    Python::attach(|py| {
        let parent = PyModule::new(py, "test_todo")?;
        todo(&parent)?;
        let tools = parent.getattr("tools")?;
        let m = tools.cast_into::<PyModule>()?;

        let created = invoke(
            &m,
            "create_todo",
            r#"{"todos":"[{\"title\":\"Read draft\"}]"}"#,
        )?;
        let id = created
            .get_item("created")?
            .get_item(0)?
            .get_item("todo_id")?;
        let ids = format!(r#"{{"todo_ids":"[\"{id}\"]"}}"#);
        invoke(
            &m,
            "update_todo",
            &format!(r#"{{"updates":"[{{\"todo_id\":\"{id}\",\"priority\":\"high\"}}]"}}"#),
        )?;
        for (name, status) in [("mark_todo_done", "done"), ("mark_todo_pending", "pending")] {
            invoke(&m, name, &ids)?;
            let list = invoke(&m, "list_todos", r#"{"priority":"high"}"#)?;
            assert!(list
                .get_item("todos")?
                .get_item(0)?
                .get_item("status")?
                .eq(status)?);
        }
        invoke(&m, "delete_todo", &ids)?;
        assert!(invoke(&m, "list_todos", "{}")?
            .get_item("todos")?
            .is_empty()?);

        Ok(())
    })
}
