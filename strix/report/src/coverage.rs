use super::*;
use std::collections::BTreeSet;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(get_available_skills, m)?)?;
    m.add_function(wrap_pyfunction!(coverage_summary, m)?)?;
    m.add_function(wrap_pyfunction!(coverage_snapshot, m)?)?;
    Ok(())
}
#[pyfunction]
fn get_available_skills(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.skills")?
        .call_method0("get_available_skills")
}
fn skills(py: Python<'_>) -> PyResult<Vec<String>> {
    let mut names = BTreeSet::new();
    match module(py, "coverage")?.call_method0("get_available_skills") {
        Ok(catalog) => {
            let entries = field(&catalog, "vulnerabilities")?;
            if !entries.is_none() {
                for entry in entries.try_iter()? {
                    let name = string(&field(&entry?, "name")?);
                    if !name.is_empty() {
                        names.insert(name);
                    }
                }
            }
        }
        Err(e) if e.is_instance_of::<PyOSError>(py) => log(
            py,
            "warning",
            "could not enumerate skills for coverage gaps",
        ),
        Err(e) => return Err(e),
    }
    Ok(names.into_iter().collect())
}
#[pyfunction(signature=(*,entries,exit_reason=None))]
pub fn coverage_snapshot<'p>(
    entries: &Obj<'p>,
    exit_reason: Option<&Obj<'p>>,
) -> PyResult<Dict<'p>> {
    let py = entries.py();
    Ok(dict!(py, "entries" => entries, "risk_skills" => skills(py)?, "exit_reason" => exit_reason))
}
#[pyfunction]
fn coverage_summary<'p>(graph: &Obj<'p>, entries: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = graph.py();
    let rows = PyList::empty(py);
    let data = dict!(py, "entries" => &rows);
    if entries.is_truthy()? {
        let agents = PyList::empty(py);
        let metadata = field(graph, "metadata")?;
        let names = field(graph, "names")?;
        if let Ok(statuses) = field(graph, "statuses")?.cast::<PyDict>() {
            for (id, _) in statuses {
                let Some(meta) = metadata
                    .cast::<PyDict>()
                    .ok()
                    .and_then(|d| d.get_item(&id).ok().flatten())
                else {
                    continue;
                };
                let assigned = field(&meta, "skills")?;
                if let Ok(items) = assigned.cast::<PyList>() {
                    let name = names
                        .cast::<PyDict>()
                        .ok()
                        .and_then(|d| d.get_item(&id).ok().flatten())
                        .filter(|v| v.is_truthy().unwrap_or(false))
                        .unwrap_or(id);
                    let labels: Vec<_> = items
                        .iter()
                        .filter_map(|s| s.extract::<String>().ok())
                        .collect();
                    agents.append(dict!(py, "agent_name" => name.str()?, "skills" => labels))?;
                }
            }
        }
        for row in entries.try_iter()? {
            let row = row?;
            let clean = PyDict::new(py);
            for k in ["surface", "risk_area", "outcome"] {
                if let Some(v) = row.cast::<PyDict>()?.get_item(k)? {
                    clean.set_item(k, v)?;
                }
            }
            rows.append(clean)?;
        }
        data.set_item("agents", agents)?;
        data.set_item("risk_skills", skills(py)?)?;
    }
    writer::format_document("coverage-summary", &data)
}
