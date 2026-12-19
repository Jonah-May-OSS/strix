//! Local report narrative validation and persistence. The caller manages
//! access checks, asynchronous execution and lifecycle transitions.
use super::*;

#[pyfunction(signature=(*,executive_summary,methodology,technical_analysis,recommendations,agent_graph,coverage))]
pub(super) fn save_narrative<'p>(
    executive_summary: &str,
    methodology: &str,
    technical_analysis: &str,
    recommendations: &str,
    agent_graph: &Dict<'p>,
    coverage: &Obj<'p>,
) -> PyResult<Dict<'p>> {
    let py = agent_graph.py();
    let sections = PyDict::new(py);
    let mut errors = vec![];
    for (key, label, text) in [
        ("executive_summary", "Executive summary", executive_summary),
        ("methodology", "Methodology", methodology),
        (
            "technical_analysis",
            "Technical analysis",
            technical_analysis,
        ),
        ("recommendations", "Recommendations", recommendations),
    ] {
        let text = trim(text);
        if text.is_empty() {
            errors.push(format!("{label} cannot be empty"));
        }
        sections.set_item(key, text)?;
    }
    if !errors.is_empty() {
        return Ok(dict!(py,"success"=>false,"error"=>"Validation failed","errors"=>errors));
    }
    let state = module(py, "state")?.call_method0("get_global_report_state")?;
    if state.is_none() {
        return Ok(
            dict!(py,"success"=>true,"scan_completed"=>true,"message"=>"Scan completed (not persisted)",
            "warning"=>"Results could not be persisted - report state unavailable"),
        );
    }
    state.call_method("update_scan_final_fields", (), Some(&sections))?;
    let count = state.getattr("vulnerability_reports")?.len()?;
    let summary = coverage.call1((agent_graph,))?;
    let out = dict!(py,"success"=>true,"scan_completed"=>true,
        "message"=>"Scan completed successfully","vulnerabilities_found"=>count);
    out.call_method1("update", (summary,))?;
    Ok(out)
}

#[test]
fn empty_narrative_sections_are_reported_in_input_order() -> PyResult<()> {
    Python::attach(|py| {
        let input = PyDict::new(py);
        let result = save_narrative(" ", "Example", "\t", "", &input, &input)?;
        let errors = result
            .as_any()
            .get_item("errors")?
            .extract::<Vec<String>>()?;
        assert_eq!(
            errors,
            [
                "Executive summary cannot be empty",
                "Technical analysis cannot be empty",
                "Recommendations cannot be empty"
            ]
        );
        Ok(())
    })
}
