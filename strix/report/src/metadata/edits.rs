//! Validate and apply edits to saved report records. The report state owns
//! persistence, rollback and the transaction lock.
use super::*;

const DYNAMIC: [&str; 5] = [
    "endpoint",
    "method",
    "poc_description",
    "poc_script_code",
    "http_exchange_ids",
];
const DEPENDENCY: [&str; 1] = ["contextual_cvss_reasoning"];

fn reject<'p>(py: Python<'p>, id: Option<&str>, msg: &str) -> PyResult<Dict<'p>> {
    let out = PyDict::new(py);
    out.set_item("success", false)?;
    out.set_item("error", msg)?;
    if let Some(id) = id {
        out.set_item("report_id", id)?;
    }
    Ok(out)
}

pub(super) fn logger(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("logging")?
        .call_method1("getLogger", ("strix.tools.reporting.tool",))
}

fn find<'p>(state: &Obj<'p>, id: &str) -> PyResult<Option<Dict<'p>>> {
    for row in state
        .call_method0("get_existing_vulnerabilities")?
        .try_iter()?
    {
        let row = row?;
        if field(&row, "id")?.eq(id)? {
            return Ok(Some(row.cast_into::<PyDict>()?));
        }
    }
    Ok(None)
}

fn check_class<'p>(id: &str, matched: &Dict<'p>, changes: &Dict<'p>) -> PyResult<Option<Dict<'p>>> {
    let py = changes.py();
    let class = _finding_class_of(matched)?;
    let foreign: &[&str] = if class == "dynamic" {
        &DEPENDENCY
    } else {
        &DYNAMIC
    };
    let mut offending = vec![];
    for &key in foreign {
        if changes.contains(key)? {
            offending.push(key);
        }
    }
    if !offending.is_empty() {
        let names = offending.join(", ");
        logger(py)?.call_method1(
            "info",
            (
                "Revision of %s carries fields (%s) a %s finding does not hold; rejecting",
                id,
                &names,
                &class,
            ),
        )?;
        let out=reject(py,Some(id),&format!("Report '{id}' is a {class} finding, so it cannot carry {names}. File your proof as its own vulnerability report instead of writing it onto this one."))?;
        out.set_item("finding_class", class)?;
        out.set_item("rejected_fields", offending)?;
        return Ok(Some(out));
    }
    if class == "dynamic" {
        return Ok(None);
    }
    revision::_rate_dependency_revision(id, matched, changes)
}

fn persistence_error<'p>(py: Python<'p>, id: &str, err: PyErr, delete: bool) -> PyResult<Dict<'p>> {
    if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
        return Err(err);
    }
    let verb = if delete { "delete" } else { "update" };
    let exc = err.value(py);
    let kw = PyDict::new(py);
    kw.set_item("exc_info", exc)?;
    logger(py)?.call_method(
        "exception",
        (format!("{verb}_vulnerability_report persistence failed"),),
        Some(&kw),
    )?;
    let message = if delete {
        let outcome = if exc.is_instance(&module(py, "state")?.getattr("ReportRollbackError")?)? {
            format!("{}. The report is still on file, but its on-disk indexes could not be rewritten and may be stale until the next report is saved",exc.getattr("cause")?.str()?)
        } else {
            format!("{}. The report is still on file", exc.str()?)
        };
        format!("Failed to delete report '{id}': {outcome}; retry the deletion.")
    } else {
        format!("Failed to revise report '{id}': {}. The report still carries its previous content; retry the update.",exc.str()?)
    };
    reject(py, Some(id), &message)
}

#[pyfunction(signature=(*,report_id,update_reason,fields,agent_id=None,agent_name=None))]
pub(super) fn _do_update<'p>(
    report_id: Option<&str>,
    update_reason: Option<&str>,
    fields: &Dict<'p>,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = fields.py();
    let id = trim(report_id.unwrap_or_default());
    let reason = update_reason.unwrap_or_default();
    if id.is_empty() || trim(reason).is_empty() {
        let missing = if id.is_empty() {
            "report_id"
        } else {
            "update_reason"
        };
        return reject(py,None,&format!("{missing} cannot be empty - name the report you are revising and state what you learned that it does not yet carry"));
    }
    let (changes, errors) = revision::_collect_update_changes(fields)?;
    if !errors.is_empty() {
        let out = reject(py, None, "Validation failed")?;
        out.set_item("errors", errors)?;
        return Ok(out);
    }
    if changes.is_empty() {
        return reject(
            py,
            None,
            "No fields to update - pass at least one field you want to replace",
        );
    }
    let state = module(py, "state")?.call_method0("get_global_report_state")?;
    if state.is_none() {
        return reject(py, None, reader::UNAVAILABLE);
    }
    if let Some(row) = find(&state, id)? {
        if let Some(out) = check_class(id, &row, &changes)? {
            return Ok(out);
        }
    }
    let kw = PyDict::new(py);
    kw.set_item("update_reason", reason)?;
    kw.set_item("updated_by_agent_id", agent_id)?;
    kw.set_item("updated_by_agent_name", agent_name)?;
    let updated = match state.call_method("update_vulnerability_report", (id, &changes), Some(&kw))
    {
        Ok(v) => v,
        Err(e) => return persistence_error(py, id, e, false),
    };
    if updated.is_none() {
        let msg = if find(&state, id)?.is_some() {
            format!("Report '{id}' already says this - nothing in your update changes it")
        } else {
            format!("Report with id '{id}' not found")
        };
        return reject(py, Some(id), &msg);
    }
    let mut names = changes.keys().extract::<Vec<String>>()?;
    names.sort();
    let severity = field(&updated, "severity")?;
    let score = field(&updated, "cvss")?;
    logger(py)?.call_method1(
        "info",
        (
            "Vulnerability report %s revised by its author: severity=%s cvss=%s fields=%s",
            id,
            &severity,
            &score,
            names.join(", "),
        ),
    )?;
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("action", "updated")?;
    out.set_item(
        "message",
        format!("Report '{id}' now carries your revision. Do not file it again."),
    )?;
    out.set_item("report_id", id)?;
    out.set_item("updated_fields", names)?;
    out.set_item("severity", severity)?;
    out.set_item("cvss_score", score)?;
    Ok(out)
}

#[pyfunction(signature=(*,report_id,delete_reason,agent_id=None,agent_name=None))]
pub(super) fn _do_delete<'p>(
    py: Python<'p>,
    report_id: Option<&str>,
    delete_reason: Option<&str>,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Dict<'p>> {
    let id = trim(report_id.unwrap_or_default());
    let reason = trim(delete_reason.unwrap_or_default());
    if id.is_empty() || reason.is_empty() {
        let missing = if id.is_empty() {
            "report_id"
        } else {
            "delete_reason"
        };
        return reject(py,None,&format!("{missing} cannot be empty - name the report you are withdrawing and state what disproved it"));
    }
    let state = module(py, "state")?.call_method0("get_global_report_state")?;
    if state.is_none() {
        return reject(py, None, reader::UNAVAILABLE);
    }
    let kw = PyDict::new(py);
    kw.set_item("delete_reason", reason)?;
    kw.set_item("deleted_by_agent_id", agent_id)?;
    kw.set_item("deleted_by_agent_name", agent_name)?;
    let deleted = match state.call_method("delete_vulnerability_report", (id,), Some(&kw)) {
        Ok(v) => v,
        Err(e) => return persistence_error(py, id, e, true),
    };
    if deleted.is_none() {
        return reject(py, Some(id), &format!("Report with id '{id}' not found"));
    }
    let author = agent_name
        .filter(|s| !s.is_empty())
        .or(agent_id)
        .filter(|s| !s.is_empty())
        .unwrap_or("an agent");
    logger(py)?.call_method1(
        "info",
        (
            "Vulnerability report %s deleted by %s: %s",
            id,
            author,
            reason.chars().take(200).collect::<String>(),
        ),
    )?;
    let title = field(&deleted, "title")?;
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("action", "deleted")?;
    out.set_item("report_id", id)?;
    out.set_item("message",format!("Report '{id}' ({}) is withdrawn and no longer counts as a finding of this scan. Do not file it again unless new evidence proves it.",title.str()?))?;
    out.set_item("title", title)?;
    out.set_item("severity", field(&deleted, "severity")?)?;
    Ok(out)
}

#[test]
fn missing_reasons_are_rejected_before_accessing_storage() -> PyResult<()> {
    Python::attach(|py| {
        let update = _do_update(Some("a"), Some(" "), &PyDict::new(py), None, None)?;
        let delete = _do_delete(py, Some("a"), None, None, None)?;
        for (view, name) in [(update, "update_reason"), (delete, "delete_reason")] {
            assert!(view
                .get_item("error")?
                .unwrap()
                .extract::<String>()?
                .starts_with(name));
        }
        Ok(())
    })
}
