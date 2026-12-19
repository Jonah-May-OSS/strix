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

#[pyfunction]
pub(super) fn coverage_summary<'p>(agent_graph: &Dict<'p>) -> PyResult<Obj<'p>> {
    let py = agent_graph.py();
    let entries = py
        .import("strix.tools.coverage.tools")?
        .call_method0("get_coverage_entries")?;
    module(py, "coverage")?.call_method1("coverage_summary", (agent_graph, entries))
}

#[pyfunction(signature=(*,parent_id,agent_graph,executive_summary,methodology,technical_analysis,recommendations))]
pub(super) fn finish_report<'p>(
    parent_id: &Obj<'p>,
    agent_graph: &Dict<'p>,
    executive_summary: &str,
    methodology: &str,
    technical_analysis: &str,
    recommendations: &str,
) -> PyResult<Dict<'p>> {
    let py = agent_graph.py();
    if !parent_id.is_none() {
        return Ok(
            dict!(py,"success"=>false,"error"=>"This tool can only be used by the root/main agent. If you are a subagent, use agent_finish instead"),
        );
    }
    let log = py
        .import("logging")?
        .call_method1("getLogger", ("strix.tools.finish.tool",))?;
    let coverage = wrap_pyfunction!(coverage_summary, py)?;
    let result = match save_narrative(
        executive_summary,
        methodology,
        technical_analysis,
        recommendations,
        agent_graph,
        &coverage,
    ) {
        Ok(result) => result,
        Err(err)
            if err.is_instance_of::<pyo3::exceptions::PyImportError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
        {
            let options = dict!(py,"exc_info"=>err.value(py));
            log.call_method(
                "exception",
                ("finish_scan persistence failed",),
                Some(&options),
            )?;
            return Ok(
                dict!(py,"success"=>false,"error"=>format!("Failed to complete scan: {}",err.value(py).str()?)),
            );
        }
        Err(err) => return Err(err),
    };
    if result.contains("warning")? && !result.contains("vulnerabilities_found")? {
        log.call_method1(
            "warning",
            ("No global report state; scan results not persisted",),
        )?;
    } else if field(&result, "success")?.is_truthy()? {
        log.call_method1(
            "info",
            (
                "finish_scan: completed scan with %d vulnerability report(s)",
                field(&result, "vulnerabilities_found")?,
            ),
        )?;
    }
    Ok(result)
}

#[test]
fn child_cannot_persist_a_final_narrative() -> PyResult<()> {
    Python::attach(|py| {
        let data = PyDict::new(py);
        let result = finish_report(&data, &data, "Summary", "Method", "Analysis", "Steps")?;
        assert!(!field(&result, "success")?.is_truthy()?);
        assert!(field(&result, "error")?
            .str()?
            .to_string()
            .contains("root/main"));
        Ok(())
    })
}
