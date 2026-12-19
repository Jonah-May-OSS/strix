//! Normalize local task-list records and retain the original JSON input formats.
use super::*;
use pyo3::exceptions::{PyTypeError, PyValueError};

const PRIORITIES: [&str; 4] = ["low", "normal", "high", "critical"];
const STATUSES: [&str; 3] = ["pending", "in_progress", "done"];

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

fn timestamp(py: Python<'_>) -> PyResult<Obj<'_>> {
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
