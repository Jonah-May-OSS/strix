//! Local record provenance and read-only views of the saved coverage ledger.
use super::*;
use pyo3::types::{PySlice, PyTuple};

const OUTCOMES: [&str; 5] = [
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
];

#[pyfunction]
fn record_author(ctx: &Obj<'_>) -> PyResult<(Option<String>, Option<String>)> {
    let context = ctx.getattr("context")?;
    let Ok(data) = context.cast::<PyDict>() else {
        return Ok((None, None));
    };
    let id = data
        .get_item("agent_id")?
        .and_then(|s| s.extract::<String>().ok());
    let name = if let (Some(key), Some(coordinator)) = (&id, data.get_item("coordinator")?) {
        let names = ctx
            .py()
            .import("builtins")?
            .call_method1("getattr", (coordinator, "names", ctx.py().None()))?;
        if let Ok(map) = names.cast::<PyDict>() {
            map.get_item(key)?.and_then(|s| s.extract::<String>().ok())
        } else {
            None
        }
    } else {
        None
    };
    Ok((id, name))
}

#[pyfunction]
pub(super) fn unused_record_id(
    records: &Dict<'_>,
    new_uuid: &Obj<'_>,
    attempts: usize,
) -> PyResult<Option<String>> {
    for _ in 0..attempts {
        let value =
            new_uuid
                .call0()?
                .getattr("hex")?
                .get_item(PySlice::new(records.py(), 0, 6, 1))?;
        if !records.contains(&value)? {
            return Ok(Some(value.extract()?));
        }
    }
    Ok(None)
}

fn text(row: &Dict<'_>, name: &str) -> PyResult<String> {
    row.call_method1("get", (name, ""))?.str()?.extract()
}

#[pyfunction]
pub(super) fn coverage_entries<'p>(records: &Dict<'p>) -> PyResult<Vec<Dict<'p>>> {
    let mut ordered = Vec::with_capacity(records.len());
    for (id, value) in records.iter() {
        let row = value.cast::<PyDict>()?.copy()?;
        row.set_item("entry_id", id)?;
        ordered.push((text(&row, "created_at")?, row));
    }
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(ordered.into_iter().map(|(_, v)| v).collect())
}

fn normalized(outcome: &str) -> String {
    outcome.trim().to_lowercase().replace(['-', ' '], "_")
}

fn invalid(py: Python<'_>, outcome: &str) -> PyResult<String> {
    Ok(format!(
        "Invalid outcome: {}. Must be one of: {}",
        PyString::new(py, outcome).repr()?,
        PyList::new(py, OUTCOMES)?
    ))
}

#[pyfunction(signature=(*,surface,risk_area,outcome,evidence))]
fn validate_coverage(
    py: Python<'_>,
    surface: &str,
    risk_area: &str,
    outcome: &str,
    evidence: &str,
) -> PyResult<(String, Vec<String>)> {
    let mut errors = vec![];
    if surface.trim().is_empty() {
        errors
            .push("surface cannot be empty - name the endpoint, route, file, or component".into());
    }
    if risk_area.trim().is_empty() {
        errors.push("risk_area cannot be empty - name what you were testing for".into());
    }
    let key = normalized(outcome);
    if !OUTCOMES.contains(&key.as_str()) {
        errors.push(invalid(py, outcome)?);
    } else if matches!(
        key.as_str(),
        "ruled_out" | "not_applicable" | "needs_follow_up"
    ) && evidence.trim().is_empty()
    {
        errors.push(format!("evidence is required for outcome '{key}' - name the specific control, the reason it does not apply, or what is still missing"));
    }
    Ok((key, errors))
}

#[pyfunction]
pub(super) fn outcome_counts<'p>(entries: &Bound<'p, PyList>) -> PyResult<Dict<'p>> {
    let mut counts = [0; OUTCOMES.len()];
    for entry in entries.iter() {
        let outcome = text(entry.cast::<PyDict>()?, "outcome")?.to_lowercase();
        if let Some(index) = OUTCOMES.iter().position(|s| *s == outcome) {
            counts[index] += 1;
        }
    }
    let result = PyDict::new(entries.py());
    for (key, count) in OUTCOMES.into_iter().zip(counts) {
        if count > 0 {
            result.set_item(key, count)?;
        }
    }
    Ok(result)
}

#[pyfunction(signature=(entries,*,outcome,surface,caller_agent_id))]
pub(super) fn coverage_listing<'p>(
    entries: &Bound<'p, PyList>,
    outcome: Option<&str>,
    surface: Option<&str>,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = entries.py();
    let result = PyDict::new(py);
    let filter = normalized(outcome.unwrap_or_default());
    if !filter.is_empty() && !OUTCOMES.contains(&filter.as_str()) {
        result.set_item("success", false)?;
        result.set_item("error", invalid(py, outcome.unwrap_or_default())?)?;
        return Ok(result);
    }
    let query = surface.unwrap_or_default().trim().to_lowercase();
    let selected = PyList::empty(py);
    for value in entries.iter() {
        let row = value.cast::<PyDict>()?;
        if !filter.is_empty() && !row.call_method1("get", ("outcome",))?.eq(&filter)? {
            continue;
        }
        if !query.is_empty() && !text(row, "surface")?.to_lowercase().contains(&query) {
            continue;
        }
        let view = PyDict::new(py);
        view.set_item("entry_id", row.call_method1("get", ("entry_id",))?)?;
        for key in ["surface", "risk_area", "outcome", "created_at"] {
            view.set_item(key, row.call_method1("get", (key, ""))?)?;
        }
        let evidence = row.call_method1("get", ("evidence", ""))?.str()?;
        if evidence.len()? > 240 {
            let part = evidence
                .get_item(PySlice::new(py, 0, 240, 1))?
                .call_method0("rstrip")?;
            view.set_item("evidence", part.add("...")?)?;
        } else if evidence.is_truthy()? {
            view.set_item("evidence", evidence)?;
        }
        if let Some(name) = row.get_item("agent_name")? {
            if name.is_truthy()? {
                view.set_item("agent_name", name)?;
            }
        }
        if let Some(history) = row
            .get_item("history")?
            .and_then(|h| h.cast_into::<PyList>().ok())
            .filter(|h| !h.is_empty())
        {
            let prior = PyList::empty(py);
            for previous in history.iter() {
                prior.append(text(previous.cast::<PyDict>()?, "outcome")?)?;
            }
            view.set_item("previous_outcomes", prior)?;
        }
        if let Some(id) = caller_agent_id {
            if row.call_method1("get", ("agent_id",))?.eq(id)? {
                view.set_item("by_you", true)?;
            }
        }
        selected.append(view)?;
    }
    // Rows, counts, and totals all refer to the same snapshot.
    result.set_item("success", true)?;
    result.set_item("filtered_count", selected.len())?;
    result.set_item("total_count", entries.len())?;
    result.set_item("entries", selected)?;
    result.set_item("outcome_counts", outcome_counts(entries)?)?;
    Ok(result)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(insert_entry, m)?)?;
    m.add_function(wrap_pyfunction!(revise_entry, m)?)?;
    m.add("VALID_OUTCOMES", PyTuple::new(m.py(), OUTCOMES)?)?;
    m.add_function(wrap_pyfunction!(record_author, m)?)?;
    m.add_function(wrap_pyfunction!(unused_record_id, m)?)?;
    m.add_function(wrap_pyfunction!(coverage_entries, m)?)?;
    m.add_function(wrap_pyfunction!(outcome_counts, m)?)?;
    m.add_function(wrap_pyfunction!(validate_coverage, m)?)?;
    m.add_function(wrap_pyfunction!(coverage_listing, m)?)
}

#[test]
fn filtered_view_keeps_snapshot_totals() -> PyResult<()> {
    Python::attach(|py| {
        let entries = PyList::empty(py);
        for name in ["First", "Second"] {
            let row = PyDict::new(py);
            row.set_item("surface", name)?;
            row.set_item("outcome", OUTCOMES[0])?;
            row.set_item("evidence", "β".repeat(241))?;
            entries.append(row)?;
        }
        let view = coverage_listing(&entries, None, Some("FIRST"), None)?;
        assert!(view.get_item("total_count")?.unwrap().eq(2)?);
        assert!(view
            .get_item("outcome_counts")?
            .unwrap()
            .get_item(OUTCOMES[0])?
            .eq(2)?);
        let rows = view.get_item("entries")?.unwrap();
        assert_eq!(rows.len()?, 1);
        assert_eq!(rows.get_item(0)?.get_item("evidence")?.len()?, 243);
        Ok(())
    })
}

fn date(py: Python<'_>) -> PyResult<Obj<'_>> {
    let dt = py.import("datetime")?;
    dt.getattr("datetime")?
        .call_method1("now", (dt.getattr("UTC")?,))?
        .call_method1("strftime", ("%Y-%m-%d %H:%M:%S UTC",))
}

fn provenance(
    row: &Dict<'_>,
    evidence: &str,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<()> {
    for (name, value) in [
        ("evidence", Some(evidence.trim())),
        ("agent_id", agent_id),
        ("agent_name", agent_name),
    ] {
        if let Some(v) = value.filter(|s| !s.is_empty()) {
            row.set_item(name, v)?;
        }
    }
    Ok(())
}

fn validation<'p>(py: Python<'p>, errors: Vec<String>) -> PyResult<Dict<'p>> {
    let out = failure_result(py, "Validation failed")?;
    out.set_item("errors", errors)?;
    Ok(out)
}

#[pyfunction(signature=(records,allocate,*,surface,risk_area,outcome,evidence,agent_id,agent_name))]
#[allow(clippy::too_many_arguments)]
pub(super) fn insert_entry<'p>(
    records: &Dict<'p>,
    allocate: &Obj<'p>,
    surface: &str,
    risk_area: &str,
    outcome: &str,
    evidence: &str,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let (outcome, errors) = validate_coverage(py, surface, risk_area, outcome, evidence)?;
    if !errors.is_empty() {
        return validation(py, errors);
    }
    let surface = surface.trim();
    let risk_area = risk_area.trim();
    let key = (surface.to_lowercase(), risk_area.to_lowercase());
    for (id, existing) in records.iter() {
        let row = existing.cast::<PyDict>()?;
        if text(row, "surface")?.trim().to_lowercase() != key.0
            || text(row, "risk_area")?.trim().to_lowercase() != key.1
        {
            continue;
        }
        let owner = match row.get_item("agent_name")? {
            Some(name) if name.is_truthy()? => name.str()?.to_string(),
            _ => "another agent".into(),
        };
        let previous = row.call_method1("get", ("outcome", ""))?;
        let msg=format!("'{surface}' ({risk_area}) already has coverage entry {id}, recorded by {owner} as '{previous}'. Two rows for one surface leave the report showing a stale conclusion beside its replacement. If your review reached a different conclusion, move that entry with update_coverage(entry_id='{id}', ...) and say in evidence what changed. If you reviewed something genuinely different, name the surface or risk area more precisely and record it again.");
        let out = failure_result(py, &msg)?;
        out.set_item("existing_entry_id", id)?;
        out.set_item("existing_outcome", previous)?;
        return Ok(out);
    }
    let id = allocate.call0()?;
    if id.is_none() {
        return failure_result(py, "Could not allocate a coverage entry id");
    }
    let row = PyDict::new(py);
    row.set_item("surface", surface)?;
    row.set_item("risk_area", risk_area)?;
    row.set_item("outcome", &outcome)?;
    row.set_item("created_at", date(py)?)?;
    provenance(&row, evidence, agent_id, agent_name)?;
    records.set_item(&id, row)?;
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("entry_id", id)?;
    out.set_item("outcome", &outcome)?;
    out.set_item(
        "message",
        format!("Coverage recorded for '{surface}' ({outcome})"),
    )?;
    Ok(out)
}

#[pyfunction(signature=(records,*,entry_id,outcome,evidence,agent_id,agent_name))]
pub(super) fn revise_entry<'p>(
    records: &Dict<'p>,
    entry_id: &Obj<'p>,
    outcome: &str,
    evidence: &str,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = records.py();
    let key = if entry_id.is_truthy()? {
        entry_id.call_method0("strip")?.extract::<String>()?
    } else {
        String::new()
    };
    let Some(row) = records.get_item(&key)? else {
        return failure_result(py,&format!("No coverage entry {}. Call list_coverage to find the entry you mean - filter by surface if you only know the name.",entry_id.repr()?));
    };
    let row = row.cast::<PyDict>()?;
    let surface = text(row, "surface")?;
    let area = text(row, "risk_area")?;
    let (outcome, errors) = validate_coverage(py, &surface, &area, outcome, evidence)?;
    if !errors.is_empty() {
        return validation(py, errors);
    }
    let previous = text(row, "outcome")?;
    let old = PyDict::new(py);
    old.set_item("outcome", &previous)?;
    old.set_item("recorded_at", row.call_method1("get", ("created_at", ""))?)?;
    for name in ["evidence", "agent_name"] {
        if let Some(v) = row.get_item(name)? {
            if v.is_truthy()? {
                old.set_item(name, v)?;
            }
        }
    }
    let history = PyList::empty(py);
    if let Some(prior) = row
        .get_item("history")?
        .and_then(|v| v.cast_into::<PyList>().ok())
    {
        for item in prior.iter() {
            history.append(item)?;
        }
    }
    history.append(old)?;
    let time = date(py)?;
    row.set_item("history", history)?;
    row.set_item("outcome", &outcome)?;
    row.set_item("updated_at", time)?;
    provenance(row, evidence, agent_id, agent_name)?;
    let out = PyDict::new(py);
    out.set_item("success", true)?;
    out.set_item("entry_id", key)?;
    out.set_item("previous_outcome", &previous)?;
    out.set_item("outcome", &outcome)?;
    out.set_item("message",format!("'{surface}' ({area}) moved from {previous} to {outcome}. The previous state is kept as history."))?;
    Ok(out)
}

#[test]
fn revision_preserves_prior_attribution() -> PyResult<()> {
    Python::attach(|py| {
        let rows = PyDict::new(py);
        let row = PyDict::new(py);
        row.set_item("surface", "a")?;
        row.set_item("risk_area", "b")?;
        row.set_item("outcome", "reported")?;
        row.set_item("agent_name", "first")?;
        rows.set_item("x", &row)?;
        let result = revise_entry(
            &rows,
            &PyString::new(py, " x "),
            "ruled_out",
            "reviewed",
            None,
            Some("second"),
        )?;
        assert!(result.get_item("success")?.unwrap().is_truthy()?);
        assert!(row
            .get_item("history")?
            .unwrap()
            .get_item(0)?
            .get_item("agent_name")?
            .eq("first")?);
        assert!(row.get_item("agent_name")?.unwrap().eq("second")?);
        Ok(())
    })
}
