//! Plain-text views of already filed reports. The ledger is authoritative
//! for IDs and ownership. Narrative findings remain a separate section.
use super::*;
use std::collections::HashSet;

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(filed_reports_by, m)?)?;
    m.add_function(wrap_pyfunction!(render_filed_report, m)?)?;
    m.add_function(wrap_pyfunction!(render_completion_report, m)?)
}

fn by_author<'p>(rows: &Obj<'p>, author: &str) -> PyResult<Vec<Obj<'p>>> {
    let mut seen = HashSet::new();
    let mut selected = Vec::new();
    for row in rows.try_iter()? {
        let row = row?;
        if !field(&row, "agent_id")?.eq(author)? {
            continue;
        }
        let id = field(&row, "id")?;
        if id.is_truthy()? && seen.insert(id.str()?.to_string()) {
            selected.push(row);
        }
    }
    Ok(selected)
}

#[pyfunction]
fn filed_reports_by<'p>(py: Python<'p>, agent_id: &str) -> PyResult<Vec<Obj<'p>>> {
    let state = state::active(py)?;
    if state.is_none() {
        return Ok(Vec::new());
    }
    by_author(
        &state.call_method0("get_existing_vulnerabilities")?,
        agent_id,
    )
}

#[pyfunction]
fn render_filed_report(report: &Obj<'_>) -> PyResult<String> {
    let mut line = format!("- {}", field(report, "id")?);
    let severity = field(report, "severity")?;
    if severity.is_truthy()? {
        line.push_str(&format!(" [{}]", severity.str()?.call_method0("upper")?));
    }
    let title = field(report, "title")?;
    if title.is_truthy()? {
        line.push_str(&format!(" {title}"));
    }
    Ok(line)
}

fn bullets(lines: &mut Vec<String>, heading: &str, values: &Obj<'_>) -> PyResult<()> {
    lines.push(String::new());
    lines.push(heading.into());
    if !values.is_truthy()? {
        lines.push("- (none)".into());
    }
    for item in values.try_iter()? {
        lines.push(format!("- {}", item?));
    }
    Ok(())
}

#[pyfunction(signature=(*,agent_name,agent_id,task,success,result_summary,findings,recommendations,open_items,filed_reports=None))]
#[allow(clippy::too_many_arguments)]
fn render_completion_report(
    agent_name: &str,
    agent_id: &str,
    task: &str,
    success: bool,
    result_summary: &str,
    findings: &Obj<'_>,
    recommendations: &Obj<'_>,
    open_items: &Obj<'_>,
    filed_reports: Option<&Obj<'_>>,
) -> PyResult<String> {
    let dt = findings.py().import("datetime")?;
    let now = dt
        .getattr("datetime")?
        .call_method1("now", (dt.getattr("UTC")?,))?
        .call_method0("isoformat")?;
    let status = if success { "SUCCESS" } else { "FAILED" };
    let mut lines = vec![
        format!("== Completion report from {agent_name} ({agent_id}) =="),
        format!("Status: {status}"),
        format!("Time: {now}"),
    ];
    if !task.is_empty() {
        lines.push(format!("Task: {task}"));
    }
    lines.extend([
        String::new(),
        "Summary:".into(),
        if result_summary.is_empty() {
            "(none)".into()
        } else {
            result_summary.to_owned()
        },
    ]);
    if findings.is_truthy()? {
        bullets(&mut lines, "Findings:", findings)?;
    }
    lines.push(String::new());
    lines.push("Vulnerability reports filed by this agent (authoritative; use these ids):".into());
    match filed_reports {
        Some(rows) if rows.is_truthy()? => {
            for row in rows.try_iter()? {
                lines.push(render_filed_report(&row?)?);
            }
        }
        _ => lines.push("- (none)".into()),
    }
    bullets(
        &mut lines,
        "Open items (unresolved, need follow-up):",
        open_items,
    )?;
    if recommendations.is_truthy()? {
        bullets(&mut lines, "Recommendations:", recommendations)?;
    }
    Ok(lines.join("\n"))
}

#[test]
fn filed_ids_keep_first_occurrence_per_author() -> PyResult<()> {
    Python::attach(|py| {
        let rows = PyList::empty(py);
        for (author, id) in [("b", "2"), ("a", ""), ("a", "2"), ("a", "1"), ("a", "2")] {
            rows.append(dict!(py,"agent_id"=>author,"id"=>id,"severity"=>"low","title"=>"Résumé"))?;
        }
        let filed = by_author(&rows, "a")?;
        assert_eq!(filed.len(), 2);
        assert!(filed[0].is(&rows.get_item(2)?));
        assert_eq!(render_filed_report(&filed[1])?, "- 1 [LOW] Résumé");
        let empty = PyList::empty(py);
        let text =
            render_completion_report("a", "id", "", false, "", &empty, &empty, &empty, None)?;
        assert!(text.contains("Status: FAILED\nTime: "));
        assert!(text.ends_with("Open items (unresolved, need follow-up):\n- (none)"));
        assert!(!text.contains("Recommendations:"));
        Ok(())
    })
}
