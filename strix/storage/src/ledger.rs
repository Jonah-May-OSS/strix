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
fn unused_record_id(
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
fn coverage_entries<'p>(records: &Dict<'p>) -> PyResult<Vec<Dict<'p>>> {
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
fn outcome_counts<'p>(entries: &Bound<'p, PyList>) -> PyResult<Dict<'p>> {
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
fn coverage_listing<'p>(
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
