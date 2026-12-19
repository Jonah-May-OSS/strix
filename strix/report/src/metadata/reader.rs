//! Read-only views of saved findings. Compact entries use an explicit
//! allowlist so adding a new field never exposes it in the list view.
use super::*;

const SEVERITIES: [&str; 6] = ["critical", "high", "medium", "low", "info", "none"];
const FIELDS: [&str; 14] = [
    "id",
    "title",
    "severity",
    "cvss",
    "confidence",
    "finding_class",
    "cve",
    "cwe",
    "target",
    "endpoint",
    "method",
    "fix_effort",
    "agent_name",
    "timestamp",
];
pub(super) const UNAVAILABLE: &str = "Report state unavailable - no reports have been filed yet";

fn text(row: &Dict<'_>, name: &str, default: &str) -> PyResult<String> {
    row.call_method1("get", (name, default))?.str()?.extract()
}

fn entry<'p>(row: &Dict<'p>, full: bool, caller: Option<&str>) -> PyResult<Dict<'p>> {
    let output = if full {
        row.copy()?
    } else {
        let out = PyDict::new(row.py());
        for name in FIELDS {
            if let Some(value) = row.get_item(name)?.filter(|v| !v.is_none()) {
                out.set_item(name, value)?;
            }
        }
        let description = row
            .call_method1("get", ("description", ""))?
            .str()?
            .call_method0("strip")?;
        if description.is_truthy()? {
            out.set_item("description_preview", preview(&description, 280)?)?;
        }
        out
    };
    if let Some(id) = caller {
        if field(row, "agent_id")?.eq(id)? {
            output.set_item("by_you", true)?;
        }
    }
    Ok(output)
}

struct Filters {
    severity: String,
    class: String,
    target: String,
    search: String,
}
impl Filters {
    fn accepts(&self, row: &Dict<'_>, severity: &str) -> PyResult<bool> {
        if !self.severity.is_empty() && self.severity != severity {
            return Ok(false);
        }
        if !self.class.is_empty()
            && text(row, "finding_class", "dynamic")?.to_lowercase() != self.class
        {
            return Ok(false);
        }
        if !self.target.is_empty() {
            let source = format!(
                "{} {}",
                text(row, "target", "")?,
                text(row, "endpoint", "")?
            );
            if !source.to_lowercase().contains(&self.target) {
                return Ok(false);
            }
        }
        Ok(self.search.is_empty()
            || text(row, "title", "")?
                .to_lowercase()
                .contains(&self.search)
            || text(row, "description", "")?
                .to_lowercase()
                .contains(&self.search))
    }
}

fn stored(py: Python<'_>) -> PyResult<Option<Obj<'_>>> {
    let state = module(py, "state")?.call_method0("get_global_report_state")?;
    if state.is_none() {
        Ok(None)
    } else {
        Ok(Some(state.call_method0("get_existing_vulnerabilities")?))
    }
}

#[pyfunction(signature=(*,severity,finding_class,target,search,include_details,caller_agent_id=None))]
pub(super) fn _do_list_reports<'p>(
    py: Python<'p>,
    severity: &Obj<'p>,
    finding_class: &Obj<'p>,
    target: &Obj<'p>,
    search: &Obj<'p>,
    include_details: bool,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    let clean = py
        .import("strix.tools.nullish")?
        .getattr("clean_optional")?;
    let lower = |s: &Obj<'p>| -> PyResult<String> {
        Ok(clean
            .call1((s,))?
            .extract::<Option<String>>()?
            .unwrap_or_default()
            .to_lowercase())
    };
    let filters = Filters {
        severity: lower(severity)?,
        class: lower(finding_class)?,
        target: lower(target)?,
        search: lower(search)?,
    };
    let mut errors = vec![];
    for (name, key, options) in [
        ("severity", &filters.severity, SEVERITIES.as_slice()),
        (
            "finding_class",
            &filters.class,
            ["dynamic", "dependency_cve"].as_slice(),
        ),
    ] {
        if !key.is_empty() && !options.contains(&key.as_str()) {
            let mut sorted = options.to_vec();
            sorted.sort_unstable();
            let value = PyString::new(py, key).repr()?;
            errors.push(format!(
                "Invalid {name}: {value}. Must be one of: {}",
                PyList::new(py, sorted)?
            ));
        }
    }
    if !errors.is_empty() {
        return Ok(dict!(py,"success"=>false,"error"=>"Validation failed","errors"=>errors));
    }
    let Some(rows) = stored(py)? else {
        return Ok(
            dict!(py,"success"=>true,"reports"=>PyList::empty(py),"filtered_count"=>0,"total_count"=>0,"severity_counts"=>PyDict::new(py),"warning"=>UNAVAILABLE),
        );
    };
    let mut counts = [0usize; 6];
    let mut matched = vec![];
    for row in rows.try_iter()? {
        let row = row?.cast_into::<PyDict>()?;
        let severity = text(&row, "severity", "")?.to_lowercase();
        let rank = SEVERITIES.iter().position(|s| *s == severity);
        // Missing severity counts as none but sorts after explicit "none".
        if severity.is_empty() {
            counts[5] += 1;
        } else if let Some(n) = rank {
            counts[n] += 1;
        }
        if filters.accepts(&row, &severity)? {
            let key = (rank.unwrap_or(99), text(&row, "id", "")?);
            matched.push((key, row));
        }
    }
    matched.sort_by(|a, b| a.0.cmp(&b.0));
    let reports = PyList::empty(py);
    for (_, row) in matched {
        reports.append(entry(&row, include_details, caller_agent_id)?)?;
    }
    let totals = PyDict::new(py);
    for (name, count) in SEVERITIES.into_iter().zip(counts) {
        if count > 0 {
            totals.set_item(name, count)?;
        }
    }
    Ok(
        dict!(py,"success"=>true,"reports"=>&reports,"filtered_count"=>reports.len(),"total_count"=>rows.len()?,"severity_counts"=>totals),
    )
}

#[pyfunction(signature=(report_id,caller_agent_id=None))]
pub(super) fn _do_get_report<'p>(
    py: Python<'p>,
    report_id: Option<&str>,
    caller_agent_id: Option<&str>,
) -> PyResult<Dict<'p>> {
    let id = trim(report_id.unwrap_or_default());
    let error = if id.is_empty() {
        "report_id cannot be empty".into()
    } else if let Some(rows) = stored(py)? {
        for row in rows.try_iter()? {
            let row = row?.cast_into::<PyDict>()?;
            if field(&row, "id")?.eq(id)? {
                return Ok(dict!(py,"success"=>true,"report"=>entry(&row,true,caller_agent_id)?));
            }
        }
        format!("Report with id '{id}' not found")
    } else {
        UNAVAILABLE.into()
    };
    Ok(dict!(py,"success"=>false,"error"=>error,"report"=>py.None()))
}

#[test]
fn compact_entry_only_exposes_display_fields() -> PyResult<()> {
    Python::attach(|py| {
        let row = PyDict::new(py);
        row.set_item("internal", "private")?;
        row.set_item("description", "β".repeat(281))?;
        let view = entry(&row, false, None)?;
        assert!(!view.contains("internal")?);
        assert!(!view.contains("description")?);
        assert_eq!(view.get_item("description_preview")?.unwrap().len()?, 283);
        assert!(entry(&row, true, None)?.contains("internal")?);
        Ok(())
    })
}
