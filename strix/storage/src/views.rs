//! Read-only, stable projections of saved notes and task lists.
use super::*;
use std::cmp::Reverse;

const PREVIEW: usize = 280;

fn field<'p>(row: &Dict<'p>, key: &str, default: &str) -> PyResult<Obj<'p>> {
    row.call_method1("get", (key, default))
}

fn matches(row: &Dict<'_>, key: &str, filter: Option<&str>) -> PyResult<bool> {
    match filter {
        Some(value) if !value.is_empty() => row.call_method1("get", (key,))?.eq(value),
        _ => Ok(true),
    }
}

#[pyfunction]
pub(super) fn mark_authorship<'p>(
    entry: &Dict<'p>,
    note: &Dict<'p>,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    for key in ["agent_name", "agent_id"] {
        if let Some(value) = note.get_item(key)? {
            if value.is_truthy()? {
                entry.set_item(key, value)?;
            }
        }
    }
    if let Some(caller) = caller_agent_id {
        if note.call_method1("get", ("agent_id",))?.eq(caller)? {
            entry.set_item("by_you", true)?;
        }
    }
    Ok(entry.clone())
}

fn note_entry<'p>(
    id: &Obj<'p>,
    note: &Dict<'p>,
    full: bool,
    caller: Option<&str>,
) -> PyResult<Dict<'p>> {
    let entry = PyDict::new(note.py());
    entry.set_item("note_id", id)?;
    for (key, default) in [
        ("title", ""),
        ("category", "general"),
        ("created_at", ""),
        ("updated_at", ""),
    ] {
        entry.set_item(key, field(note, key, default)?)?;
    }
    entry.set_item(
        "tags",
        note.call_method1("get", ("tags", PyList::empty(note.py())))?,
    )?;
    let content = field(note, "content", "")?.str()?;
    if full {
        entry.set_item("content", content)?;
    } else if content.len()? > PREVIEW {
        let part = content
            .get_item(pyo3::types::PySlice::new(note.py(), 0, PREVIEW as isize, 1))?
            .call_method0("rstrip")?;
        entry.set_item("content_preview", part.add("...")?)?;
    } else if content.is_truthy()? {
        entry.set_item("content_preview", content)?;
    }
    mark_authorship(&entry, note, caller)
}

#[pyfunction(signature=(records,*,category=None,tags=None,search=None,include_content=false,caller_agent_id=None))]
fn list_notes<'p>(
    records: &Dict<'p>,
    category: Option<&str>,
    tags: Option<&Bound<'p, PyList>>,
    search: Option<&str>,
    include_content: bool,
    caller_agent_id: Option<&str>,
) -> PyResult<Vec<Dict<'p>>> {
    let query = search.filter(|s| !s.is_empty()).map(str::to_lowercase);
    let mut rows = Vec::new();
    for (id, item) in records.iter() {
        let note = item.cast::<PyDict>()?;
        if !matches(note, "category", category)? {
            continue;
        }
        if let Some(tags) = tags.filter(|t| !t.is_empty()) {
            let Some(values) = note.get_item("tags")? else {
                continue;
            };
            let mut found = false;
            for tag in tags.iter() {
                if values.contains(tag)? {
                    found = true;
                    break;
                }
            }
            if !found {
                continue;
            }
        }
        if let Some(query) = &query {
            if !field(note, "title", "")?
                .call_method0("lower")?
                .contains(query)?
                && !field(note, "content", "")?
                    .call_method0("lower")?
                    .contains(query)?
            {
                continue;
            }
        }
        let date = field(note, "created_at", "")?.extract::<String>()?;
        rows.push((
            Reverse(date),
            note_entry(&id, note, include_content, caller_agent_id)?,
        ));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

fn rank(row: &Dict<'_>, key: &str, default: &str, values: &[&str]) -> PyResult<usize> {
    let value = field(row, key, default)?;
    for (n, name) in values.iter().enumerate() {
        if value.eq(*name)? {
            return Ok(n);
        }
    }
    Ok(99)
}

#[pyfunction(signature=(records,*,status=None,priority=None))]
pub(super) fn sorted_todos<'p>(
    records: &Dict<'p>,
    status: Option<&str>,
    priority: Option<&str>,
) -> PyResult<Vec<Dict<'p>>> {
    let mut rows = Vec::new();
    for (id, item) in records.iter() {
        let todo = item.cast::<PyDict>()?;
        if !matches(todo, "status", status)? || !matches(todo, "priority", priority)? {
            continue;
        }
        let key = (
            rank(
                todo,
                "status",
                "pending",
                &["done", "in_progress", "pending"],
            )?,
            rank(
                todo,
                "priority",
                "normal",
                &["critical", "high", "normal", "low"],
            )?,
            field(todo, "created_at", "")?.extract::<String>()?,
        );
        let copy = todo.copy()?;
        copy.set_item("todo_id", id)?;
        rows.push((key, copy));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

#[pyfunction(signature=(records,*,category=None,tags=None,search=None,include_content=false,caller_agent_id=None))]
pub(super) fn note_listing<'p>(
    records: &Dict<'p>,
    category: Option<&str>,
    tags: Option<&Bound<'p, PyList>>,
    search: Option<&str>,
    include_content: bool,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let (out, notes, count) = match list_notes(
        records,
        category,
        tags,
        search,
        include_content,
        caller_agent_id,
    ) {
        Ok(items) => {
            let out = PyDict::new(py);
            out.set_item("success", true)?;
            (out, items, records.len())
        }
        Err(err)
            if err.is_instance_of::<pyo3::exceptions::PyTypeError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyValueError>(py) =>
        {
            (
                failure_result(
                    py,
                    &format!("Failed to list notes: {}", err.value(py).str()?),
                )?,
                vec![],
                0,
            )
        }
        Err(err) => return Err(err),
    };
    out.set_item("filtered_count", notes.len())?;
    out.set_item("total_count", count)?;
    out.set_item("notes", notes)?;
    Ok(out)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(mark_authorship, m)?)?;
    m.add_function(wrap_pyfunction!(list_notes, m)?)?;
    m.add_function(wrap_pyfunction!(note_listing, m)?)?;
    m.add_function(wrap_pyfunction!(sorted_todos, m)?)
}

#[test]
fn previews_preserve_codepoints_and_ties_are_stable() -> PyResult<()> {
    Python::attach(|py| {
        let notes = PyDict::new(py);
        let item = PyDict::new(py);
        let text = "é🦉".repeat(140);
        item.set_item("content", format!("{text}tail"))?;
        item.set_item("agent_id", "owner")?;
        notes.set_item("b", &item)?;
        notes.set_item("a", &item)?;
        let rows = list_notes(&notes, None, None, Some("TAIL"), false, Some("owner"))?;
        assert_eq!(rows.len(), 2);
        assert!(rows[0].get_item("note_id")?.unwrap().eq("b")?);
        assert!(rows[0]
            .get_item("content_preview")?
            .unwrap()
            .eq(format!("{text}..."))?);
        assert!(rows[0].get_item("by_you")?.unwrap().is_truthy()?);
        assert!(!item.contains("by_you")?);
        let tasks = sorted_todos(&notes, None, None)?;
        assert!(tasks[0].get_item("todo_id")?.unwrap().eq("b")?);
        Ok(())
    })
}
