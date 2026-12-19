//! Normalize local task-list records and retain the original JSON input formats.
use super::*;
use pyo3::exceptions::{PyTypeError, PyValueError};

const PRIORITIES: [&str; 4] = ["low", "normal", "high", "critical"];
pub(super) const STATUSES: [&str; 3] = ["pending", "in_progress", "done"];

#[pyfunction(signature=(priority,default="normal"))]
fn _normalize_priority(priority: &Obj<'_>, default: &str) -> PyResult<String> {
    let candidate = if priority.is_truthy()? {
        priority.str()?.to_string()
    } else if default.is_empty() {
        "normal".to_string()
    } else {
        default.to_owned()
    };
    let value = candidate.trim().to_lowercase();
    if PRIORITIES.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(PyValueError::new_err(format!(
            "Invalid priority. Must be one of: {}",
            PRIORITIES.join(", ")
        )))
    }
}

#[pyfunction(signature=(priority,default="normal"))]
fn _coerce_priority(priority: &Obj<'_>, default: &str) -> PyResult<String> {
    match _normalize_priority(priority, default) {
        Err(e) if e.is_instance_of::<PyValueError>(priority.py()) => Ok(default.to_owned()),
        result => result,
    }
}

enum Format {
    Ids,
    Updates,
    Tasks,
}

fn parse<'p>(raw: &Obj<'p>, format: Format) -> PyResult<Obj<'p>> {
    let py = raw.py();
    if raw.is_none() {
        return Ok(PyList::empty(py).into_any());
    }
    if !raw.is_instance_of::<PyString>() {
        return Ok(raw.clone());
    }
    let text = raw.call_method0("strip")?;
    if !text.is_truthy()? {
        return Ok(PyList::empty(py).into_any());
    }
    let json = py.import("json")?;
    match json.call_method1("loads", (&text,)) {
        Err(err)
            if err
                .value(py)
                .is_instance(&json.getattr("JSONDecodeError")?)? =>
        {
            match format {
                Format::Ids => text.call_method1("split", (",",)),
                Format::Updates => {
                    let error = PyValueError::new_err("Updates must be valid JSON");
                    error.set_cause(py, Some(err));
                    Err(error)
                }
                Format::Tasks => {
                    let lines = PyList::empty(py);
                    for line in text.call_method0("splitlines")?.try_iter()? {
                        let title = line?.call_method1("strip", (" -*\t",))?;
                        if title.is_truthy()? {
                            lines.append(title)?;
                        }
                    }
                    Ok(lines.into_any())
                }
            }
        }
        result => result,
    }
}

fn entries<'p>(data: Obj<'p>, error: &str) -> PyResult<Bound<'p, PyList>> {
    if data.is_instance_of::<PyDict>() {
        return PyList::new(data.py(), [data]);
    }
    data.cast_into::<PyList>()
        .map_err(|_| PyTypeError::new_err(error.to_string()))
}

#[pyfunction]
fn _normalize_todo_ids(raw_ids: &Obj<'_>) -> PyResult<Vec<String>> {
    let parsed = parse(raw_ids, Format::Ids)?;
    let normalize = |item: &Obj<'_>| item.str()?.call_method0("strip")?.extract::<String>();
    let Ok(values) = parsed.cast::<PyList>() else {
        return Ok(vec![normalize(&parsed)?]);
    };
    let mut ids = vec![];
    for value in values.iter() {
        let id = normalize(&value)?;
        if !id.is_empty() {
            ids.push(id);
        }
    }
    Ok(ids)
}

#[pyfunction]
fn _normalize_bulk_updates<'p>(raw_updates: &Obj<'p>) -> PyResult<Vec<Dict<'p>>> {
    let values = entries(
        parse(raw_updates, Format::Updates)?,
        "Updates must be a list of update objects",
    )?;
    let mut normalized = vec![];
    for value in values.iter() {
        let Ok(row) = value.cast::<PyDict>() else {
            return Err(PyTypeError::new_err(
                "Each update must be an object with todo_id",
            ));
        };
        let mut id = row.call_method1("get", ("todo_id",))?;
        if !id.is_truthy()? {
            id = row.call_method1("get", ("id",))?;
        }
        if !id.is_truthy()? {
            return Err(PyValueError::new_err("Each update must include 'todo_id'"));
        }
        let out = PyDict::new(value.py());
        out.set_item("todo_id", id.str()?.call_method0("strip")?)?;
        for key in ["title", "description", "priority", "status"] {
            out.set_item(key, row.call_method1("get", (key,))?)?;
        }
        normalized.push(out);
    }
    Ok(normalized)
}

#[pyfunction]
fn _normalize_bulk_todos<'p>(raw_todos: &Obj<'p>) -> PyResult<Vec<Dict<'p>>> {
    let values = entries(
        parse(raw_todos, Format::Tasks)?,
        "Todos must be provided as a list, dict, or JSON string",
    )?;
    let mut normalized = vec![];
    for value in values.iter() {
        let py = value.py();
        let out = PyDict::new(py);
        if value.is_instance_of::<PyString>() {
            let title = value.call_method0("strip")?;
            if !title.is_truthy()? {
                continue;
            }
            out.set_item("title", title)?;
        } else if let Ok(row) = value.cast::<PyDict>() {
            let title = row.call_method1("get", ("title",))?;
            if !title.is_instance_of::<PyString>() || !title.call_method0("strip")?.is_truthy()? {
                return Err(PyValueError::new_err(
                    "Each todo entry must include a non-empty 'title'",
                ));
            }
            out.set_item("title", title.call_method0("strip")?)?;
            let description = row.call_method1("get", ("description",))?;
            let description = if description.is_truthy()? {
                description.call_method0("strip")?
            } else {
                description
            };
            out.set_item(
                "description",
                description.is_truthy()?.then_some(description),
            )?;
            out.set_item("priority", row.call_method1("get", ("priority",))?)?;
        } else {
            return Err(PyTypeError::new_err(
                "Each todo entry must be a string or object with a title",
            ));
        }
        normalized.push(out);
    }
    Ok(normalized)
}

pub(super) fn timestamp(py: Python<'_>) -> PyResult<Obj<'_>> {
    let dt = py.import("datetime")?;
    dt.getattr("datetime")?
        .call_method1("now", (dt.getattr("UTC")?,))?
        .call_method0("isoformat")
}

#[pyfunction(signature=(agent_todos,todo_id,title=None,description=None,priority=None,status=None))]
fn _apply_single_update<'p>(
    agent_todos: &Dict<'p>,
    todo_id: &str,
    title: Option<&Obj<'p>>,
    description: Option<&Obj<'p>>,
    priority: Option<&Obj<'p>>,
    status: Option<&Obj<'p>>,
) -> PyResult<Option<Dict<'p>>> {
    let py = agent_todos.py();
    let error = |msg: String| -> PyResult<Option<Dict<'p>>> {
        let row = PyDict::new(py);
        row.set_item("todo_id", todo_id)?;
        row.set_item("error", msg)?;
        Ok(Some(row))
    };
    let Some(task) = agent_todos.get_item(todo_id)? else {
        return error(format!("Todo with ID '{todo_id}' not found"));
    };
    if let Some(title) = title {
        let value = title.call_method0("strip")?;
        if !value.is_truthy()? {
            return error("Title cannot be empty".into());
        }
        task.set_item("title", value)?;
    }
    if let Some(description) = description {
        let value = if description.is_truthy()? {
            Some(description.call_method0("strip")?)
        } else {
            None
        };
        task.set_item("description", value)?;
    }
    if let Some(priority) = priority {
        let fallback = task
            .call_method1("get", ("priority", "normal"))?
            .str()?
            .to_string();
        match _normalize_priority(priority, &fallback) {
            Ok(value) => task.set_item("priority", value)?,
            Err(e) if e.is_instance_of::<PyValueError>(py) => {
                return error(e.value(py).str()?.to_string())
            }
            Err(e) => return Err(e),
        }
    }
    if let Some(status) = status {
        let value = status.call_method0("lower")?.extract::<String>()?;
        if !STATUSES.contains(&value.as_str()) {
            return error(format!(
                "Invalid status. Must be one of: {}",
                STATUSES.join(", ")
            ));
        }
        task.set_item("status", &value)?;
        task.set_item(
            "completed_at",
            if value == "done" {
                Some(timestamp(py)?)
            } else {
                None
            },
        )?;
    }
    task.set_item("updated_at", timestamp(py)?)?;
    Ok(None)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(create_todos, m)?)?;
    m.add_function(wrap_pyfunction!(todo_listing, m)?)?;
    m.add_function(wrap_pyfunction!(update_todos, m)?)?;
    m.add_function(wrap_pyfunction!(change_todos, m)?)?;
    m.add("VALID_PRIORITIES", PyList::new(m.py(), PRIORITIES)?)?;
    m.add("VALID_STATUSES", PyList::new(m.py(), STATUSES)?)?;
    m.add_function(wrap_pyfunction!(_normalize_priority, m)?)?;
    m.add_function(wrap_pyfunction!(_coerce_priority, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize_bulk_todos, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize_bulk_updates, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize_todo_ids, m)?)?;
    m.add_function(wrap_pyfunction!(_apply_single_update, m)?)
}

#[test]
fn bulk_input_accepts_bullets_and_requires_update_ids() -> PyResult<()> {
    Python::attach(|py| {
        let rows = _normalize_bulk_todos(&PyString::new(py, "- First\n * Second"))?;
        assert_eq!(rows.len(), 2);
        assert!(rows[1].get_item("title")?.unwrap().eq("Second")?);
        let err = _normalize_bulk_updates(&PyString::new(py, "[{}]")).unwrap_err();
        assert!(err.is_instance_of::<PyValueError>(py));
        Ok(())
    })
}

fn with_tasks<'p>(records: &Dict<'p>, result: Dict<'p>) -> PyResult<Dict<'p>> {
    result.set_item("todos", views::sorted_todos(records, None, None)?)?;
    result.set_item("total_count", records.len())?;
    Ok(result)
}

#[pyfunction]
fn create_todos<'p>(records: &Dict<'p>, todos: &Obj<'p>, new_uuid: &Obj<'p>) -> PyResult<Dict<'p>> {
    use std::collections::HashSet;
    let py = records.py();
    let tasks = _normalize_bulk_todos(todos)?;
    if tasks.is_empty() {
        return failure_result(py, "Provide a non-empty 'todos' list to create");
    }
    let mut seen = HashSet::new();
    for (_, row) in records.iter() {
        seen.insert(
            row.get_item("title")?
                .call_method0("strip")?
                .call_method0("lower")?
                .extract::<String>()?,
        );
    }
    let staged = records.copy()?;
    let created = PyList::empty(py);
    let skipped = PyList::empty(py);
    for task in tasks {
        let title = task.as_any().get_item("title")?;
        let item = PyDict::new(py);
        item.set_item("title", &title)?;
        if !seen.insert(title.call_method0("lower")?.extract::<String>()?) {
            item.set_item("reason", "duplicate title")?;
            skipped.append(item)?;
            continue;
        }
        let priority = _coerce_priority(&task.call_method1("get", ("priority",))?, "normal")?;
        let Some(id) = ledger::unused_record_id(&staged, new_uuid, 1024)? else {
            return Err(PyValueError::new_err("Failed to generate a unique todo ID"));
        };
        let time = timestamp(py)?;
        let row = PyDict::new(py);
        row.set_item("title", title)?;
        row.set_item("description", task.call_method1("get", ("description",))?)?;
        row.set_item("priority", &priority)?;
        row.set_item("status", "pending")?;
        row.set_item("created_at", &time)?;
        row.set_item("updated_at", time)?;
        row.set_item("completed_at", py.None())?;
        staged.set_item(&id, row)?;
        item.set_item("todo_id", id)?;
        item.set_item("priority", priority)?;
        created.append(item)?;
    }
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("created_count", created.len())?;
    out.set_item("created", created)?;
    out.set_item("skipped", skipped)?;
    let result = with_tasks(&staged, out)?;
    records.call_method1("update", (staged,))?;
    Ok(result)
}

#[pyfunction(signature=(records,status=None,priority=None))]
fn todo_listing<'p>(
    records: &Dict<'p>,
    status: Option<&str>,
    priority: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let rows = views::sorted_todos(
        records,
        status.map(str::to_lowercase).as_deref(),
        priority.map(str::to_lowercase).as_deref(),
    )?;
    let counts = PyDict::new(py);
    for name in STATUSES {
        counts.set_item(name, 0)?;
    }
    for row in &rows {
        let key = row.call_method1("get", ("status", "pending"))?;
        let n = counts.call_method1("get", (&key, 0))?.extract::<usize>()?;
        counts.set_item(key, n + 1)?;
    }
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("filtered_count", rows.len())?;
    out.set_item("total_count", records.len())?;
    out.set_item("summary", counts)?;
    out.set_item("todos", rows)?;
    Ok(out)
}

fn batch_result<'p>(
    records: &Dict<'p>,
    key: &str,
    ids: Vec<String>,
    errors: Vec<Dict<'p>>,
) -> PyResult<Dict<'p>> {
    let out = PyDict::new(records.py());
    out.set_item("success", errors.is_empty())?;
    out.set_item(format!("{key}_count"), ids.len())?;
    out.set_item(key, ids)?;
    if !errors.is_empty() {
        out.set_item("errors", errors)?;
    }
    with_tasks(records, out)
}

#[pyfunction]
fn update_todos<'p>(records: &Dict<'p>, updates: &Obj<'p>) -> PyResult<Dict<'p>> {
    let tasks = _normalize_bulk_updates(updates)?;
    if tasks.is_empty() {
        return failure_result(records.py(), "Provide a non-empty 'updates' list");
    }
    let mut updated = vec![];
    let mut errors = vec![];
    for task in tasks {
        let field = |name: &str| -> PyResult<Option<Obj<'p>>> {
            Ok(task.get_item(name)?.filter(|v| !v.is_none()))
        };
        let id = task.as_any().get_item("todo_id")?.extract::<String>()?;
        if let Some(err) = _apply_single_update(
            records,
            &id,
            field("title")?.as_ref(),
            field("description")?.as_ref(),
            field("priority")?.as_ref(),
            field("status")?.as_ref(),
        )? {
            errors.push(err);
        } else {
            updated.push(id);
        }
    }
    batch_result(records, "updated", updated, errors)
}

#[pyfunction(signature=(records,todo_ids,*,new_status))]
fn change_todos<'p>(
    records: &Dict<'p>,
    todo_ids: &Obj<'p>,
    new_status: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let ids = _normalize_todo_ids(todo_ids)?;
    if ids.is_empty() {
        let action = new_status.map_or_else(|| "delete".to_owned(), |s| format!("mark as {s}"));
        return failure_result(
            py,
            &format!("Provide a non-empty 'todo_ids' list to {action}"),
        );
    }
    let mut changed = vec![];
    let mut errors = vec![];
    let time = timestamp(py)?;
    for id in ids {
        let Some(row) = records.get_item(&id)? else {
            let err = PyDict::new(py);
            err.set_item("todo_id", &id)?;
            err.set_item("error", format!("Todo with ID '{id}' not found"))?;
            errors.push(err);
            continue;
        };
        if let Some(status) = new_status {
            row.set_item("status", status)?;
            row.set_item("completed_at", (status == "done").then_some(&time))?;
            row.set_item("updated_at", &time)?;
        } else {
            records.del_item(&id)?;
        }
        changed.push(id);
    }
    let key = if new_status.is_some() {
        "marked"
    } else {
        "deleted"
    };
    let out = batch_result(records, key, changed, errors)?;
    if let Some(status) = new_status {
        out.set_item("new_status", status)?;
    }
    Ok(out)
}

#[test]
fn partial_deletion_returns_remaining_snapshot() -> PyResult<()> {
    Python::attach(|py| {
        let records = PyDict::new(py);
        records.set_item("a", PyDict::new(py))?;
        let out = change_todos(&records, PyList::new(py, ["missing", "a"])?.as_any(), None)?;
        assert!(out.get_item("deleted_count")?.unwrap().eq(1)?);
        assert!(!out.get_item("success")?.unwrap().is_truthy()?);
        assert!(records.is_empty());
        Ok(())
    })
}

#[test]
fn duplicate_short_ids_cannot_overwrite_a_batch() -> PyResult<()> {
    Python::attach(|py| {
        let records = PyDict::new(py);
        let uuid = py.import("uuid")?.call_method0("uuid4")?;
        let constant = py
            .import("itertools")?
            .call_method1("repeat", (uuid,))?
            .getattr("__next__")?;
        let items = PyString::new(py, "first\nsecond");
        let error = create_todos(&records, &items, &constant).unwrap_err();
        assert!(error.is_instance_of::<PyValueError>(py));
        assert!(records.is_empty());
        Ok(())
    })
}
