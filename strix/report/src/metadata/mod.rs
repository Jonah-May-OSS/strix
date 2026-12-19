//! Local report schema validation, dependency ratings, and saved-report views.
use super::*;
use pyo3::types::{PySlice, PyString};
mod contracts;
mod dependency;
mod edits;
mod locations;
mod messages;
mod narrative;
mod rating;
mod reader;
mod records;
mod revision;
use messages::*;

const REASON_LIMIT: usize = 2000;
const CONFIDENCE: [&str; 3] = ["high", "low", "medium"];
const EFFORT: [&str; 4] = ["high", "low", "medium", "trivial"];

fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

fn blank(value: &Obj<'_>) -> PyResult<bool> {
    Ok(!value.is_truthy()? || !value.str()?.call_method0("strip")?.is_truthy()?)
}

fn preview<'p>(text: &Obj<'p>, len: usize) -> PyResult<Obj<'p>> {
    if text.len()? <= len {
        return Ok(text.clone());
    }
    text.get_item(PySlice::new(text.py(), 0, len as isize, 1))?
        .call_method0("rstrip")?
        .add("...")
}

#[pyfunction]
fn _finding_class_of(report: &Dict<'_>) -> PyResult<String> {
    let declared = field(report, "finding_class")?;
    if declared.is_truthy()? {
        return Ok(declared.str()?.to_string().to_lowercase());
    }
    Ok(if field(report, "dependency_metadata")?.is_truthy()? {
        "dependency_cve"
    } else {
        "dynamic"
    }
    .into())
}

#[pyfunction]
fn _with_warning<'p>(result: &Dict<'p>, warning: Option<&str>) -> PyResult<Dict<'p>> {
    if let Some(text) = warning.filter(|s| !s.is_empty()) {
        if field(result, "success")?.is_truthy()? {
            result.set_item("warning", text)?;
        }
    }
    Ok(result.clone())
}

#[pyfunction(signature=(*,counterevidence,confidence,confidence_rationale,severity_change_conditions))]
fn _validate_analysis_fields(
    counterevidence: &Obj<'_>,
    confidence: &Obj<'_>,
    confidence_rationale: &Obj<'_>,
    severity_change_conditions: &Obj<'_>,
) -> PyResult<Vec<String>> {
    let mut errors = vec![];
    if blank(counterevidence)? {
        errors.push(MISSING_COUNTEREVIDENCE.into());
    }
    if blank(severity_change_conditions)? {
        errors.push(MISSING_CONDITIONS.into());
    }
    let valid = PyList::new(confidence.py(), CONFIDENCE)?;
    if !valid.contains(confidence)? {
        errors.push(format!(
            "Invalid confidence: {}. Must be one of: {valid}",
            confidence.repr()?
        ));
    } else if !confidence.eq("high")? && blank(confidence_rationale)? {
        errors.push(MISSING_RATIONALE.into());
    }
    Ok(errors)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(contracts::report_tool, m)?)?;
    m.add_function(wrap_pyfunction!(contracts::saved_report, m)?)?;
    m.add_function(wrap_pyfunction!(narrative::finish_report, m)?)?;
    m.add_function(wrap_pyfunction!(narrative::coverage_summary, m)?)?;
    m.add("_MAX_CONTEXTUAL_REASONING_CHARS", REASON_LIMIT)?;
    m.add(
        "_VALID_CONFIDENCE",
        pyo3::types::PyFrozenSet::new(m.py(), CONFIDENCE)?,
    )?;
    m.add(
        "_VALID_FIX_EFFORT",
        pyo3::types::PyFrozenSet::new(m.py(), EFFORT)?,
    )?;
    macro_rules! add { ($($f:path),* $(,)?) => { $(m.add_function(wrap_pyfunction!($f,m)?)?;)* }; }
    add!(
        _finding_class_of,
        _with_warning,
        _validate_analysis_fields,
        locations::_validate_file_path,
        locations::_validate_manifest_path,
        locations::_normalize_code_locations,
        locations::_validate_code_locations,
        locations::_extract_cve,
        locations::_extract_cwe,
        locations::_validate_cve,
        locations::_validate_cwe,
        locations::_validate_identifiers,
        locations::_normalize_http_exchange_ids,
        locations::_validate_fix_verification,
        rating::_validate_cvss_breakdown,
        rating::_calculate_cvss,
        rating::_validate_advisory_cvss,
        rating::_validate_contextual_cvss,
        rating::_resolve_dependency_rating,
        rating::_dependency_severity,
        dependency::_build_dependency_metadata,
        dependency::_build_dependency_evidence,
        reader::_do_list_reports,
        reader::_do_get_report,
        records::_validate_required_text,
        records::creation_arguments,
        records::revision_arguments,
        records::stored_receipt,
        records::prepare_finding,
        records::prepare_dependency,
        records::duplicate_receipt,
        records::creation_receipt,
        narrative::save_narrative,
        edits::_do_update,
        edits::_do_delete,
        revision::_collect_update_changes,
        revision::_rate_dependency_revision
    );
    Ok(())
}
