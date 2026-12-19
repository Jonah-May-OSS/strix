//! Note record mutations. The caller holds the store lock across mutation and persistence.
use super::*;
use crate::todos::timestamp;

const CATEGORIES: [&str; 6] = [
    "general",
    "findings",
    "methodology",
    "questions",
    "plan",
    "wiki",
];

pub(super) fn failure<'p>(
    py: Python<'p>,
    message: &str,
    field: Option<&str>,
) -> PyResult<Dict<'p>> {
    let out = failure_result(py, message)?;
    if let Some(key) = field {
        out.set_item(key, py.None())?;
    }
    Ok(out)
}

fn receipt<'p>(records: &Dict<'p>, id: &str, title: &str, verb: &str) -> PyResult<Dict<'p>> {
    let out = PyDict::new(records.py());
    out.set_item("success", true)?;
    out.set_item("note_id", id)?;
    out.set_item("message", format!("Note '{title}' {verb} successfully"))?;
    out.set_item("total_count", records.len())?;
    Ok(out)
}

#[pyfunction(signature=(records,allocate,title,content,category="general",tags=None,agent_id=None,agent_name=None))]
#[allow(clippy::too_many_arguments)]
pub(super) fn create_note<'p>(
    records: &Dict<'p>,
    allocate: &Obj<'p>,
    title: &str,
    content: &str,
    category: &str,
    tags: Option<&Bound<'p, PyList>>,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let invalid = |msg: &str| failure(py, msg, Some("note_id"));
    if title.trim().is_empty() {
        return invalid("Title cannot be empty");
    }
    if content.trim().is_empty() {
        return invalid("Content cannot be empty");
    }
    if !CATEGORIES.contains(&category) {
        return invalid(&format!(
            "Invalid category. Must be one of: {}",
            CATEGORIES.join(", ")
        ));
    }
    let Some(id) = allocate.call0()?.extract::<Option<String>>()? else {
        return invalid("Failed to generate a unique note ID");
    };
    let note = PyDict::new(py);
    note.set_item("title", title.trim())?;
    note.set_item("content", content.trim())?;
    note.set_item("category", category)?;
    note.set_item(
        "tags",
        tags.filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| PyList::empty(py)),
    )?;
    let time = timestamp(py)?;
    note.set_item("created_at", &time)?;
    note.set_item("updated_at", time)?;
    for (key, value) in [("agent_id", agent_id), ("agent_name", agent_name)] {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            note.set_item(key, v)?;
        }
    }
    records.set_item(&id, note)?;
    receipt(records, &id, title, "created")
}

#[pyfunction(signature=(records,note_id,caller_agent_id=None))]
pub(super) fn get_note<'p>(
    records: &Dict<'p>,
    note_id: &str,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    if note_id.trim().is_empty() {
        return failure(py, "Note ID cannot be empty", Some("note"));
    }
    let Some(row) = records.get_item(note_id)? else {
        return failure(
            py,
            &format!("Note with ID '{note_id}' not found"),
            Some("note"),
        );
    };
    let note = row.cast::<PyDict>()?;
    let view = note.copy()?;
    view.set_item("note_id", note_id)?;
    views::mark_authorship(&view, note, caller_agent_id)?;
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("note", view)?;
    Ok(out)
}

#[pyfunction(signature=(records,note_id,title=None,content=None,tags=None))]
pub(super) fn update_note<'p>(
    records: &Dict<'p>,
    note_id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tags: Option<&Bound<'p, PyList>>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let Some(row) = records.get_item(note_id)? else {
        return failure_result(py, &format!("Note with ID '{note_id}' not found"));
    };
    if title.is_some_and(|s| s.trim().is_empty()) {
        return failure_result(py, "Title cannot be empty");
    }
    if content.is_some_and(|s| s.trim().is_empty()) {
        return failure_result(py, "Content cannot be empty");
    }
    let time = timestamp(py)?;
    if let Some(value) = title {
        row.set_item("title", value.trim())?;
    }
    if let Some(value) = content {
        row.set_item("content", value.trim())?;
    }
    if let Some(value) = tags {
        row.set_item("tags", value)?;
    }
    row.set_item("updated_at", time)?;
    receipt(
        records,
        note_id,
        &row.get_item("title")?.str()?.to_string(),
        "updated",
    )
}

#[pyfunction]
pub(super) fn delete_note<'p>(records: &Dict<'p>, note_id: &str) -> PyResult<Dict<'p>> {
    let Some(row) = records.get_item(note_id)? else {
        return failure_result(records.py(), &format!("Note with ID '{note_id}' not found"));
    };
    let title = row.get_item("title")?.str()?.to_string();
    records.del_item(note_id)?;
    receipt(records, note_id, &title, "deleted")
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(create_note, m)?)?;
    m.add_function(wrap_pyfunction!(get_note, m)?)?;
    m.add_function(wrap_pyfunction!(update_note, m)?)?;
    m.add_function(wrap_pyfunction!(delete_note, m)?)
}

#[test]
fn rejected_edit_leaves_original_note_intact() -> PyResult<()> {
    Python::attach(|py| {
        let records = PyDict::new(py);
        let row = PyDict::new(py);
        row.set_item("title", "before")?;
        records.set_item("a", &row)?;
        let out = update_note(&records, "a", Some("after"), Some(" "), None)?;
        assert!(!out.get_item("success")?.unwrap().is_truthy()?);
        assert!(row.get_item("title")?.unwrap().eq("before")?);
        Ok(())
    })
}
