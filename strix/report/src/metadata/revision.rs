//! Normalize a proposed revision before any stored record is changed.
use super::locations::*;
use super::rating::*;
use super::*;

#[pyfunction]
pub(super) fn _collect_update_changes<'p>(fields: &Dict<'p>) -> PyResult<(Dict<'p>, Vec<String>)> {
    let py = fields.py();
    let clean = py
        .import("strix.tools.nullish")?
        .getattr("clean_optional")?;
    let optional = |key: &str| clean.call1((field(fields, key)?,));
    let mut errors = vec![];
    let changes = PyDict::new(py);
    for &name in UPDATE_FIELDS {
        let value = optional(name)?;
        if !value.is_none() {
            changes.set_item(name, value)?;
        }
    }
    for (key, valid) in [
        ("confidence", CONFIDENCE.as_slice()),
        ("fix_effort", EFFORT.as_slice()),
    ] {
        let value = optional(key)?;
        if value.is_none() {
            continue;
        }
        let normalized = value.call_method0("lower")?;
        let allowed = PyList::new(py, valid)?;
        if allowed.contains(&normalized)? {
            changes.set_item(key, normalized)?;
        } else {
            errors.push(format!(
                "Invalid {key}: {}. Must be one of: {allowed}",
                normalized.repr()?
            ));
        }
    }
    let breakdown = field(fields, "cvss_breakdown")?;
    if !breakdown.is_none() {
        let invalid = _validate_cvss_breakdown(&breakdown)?;
        if invalid.is_empty() {
            match _calculate_cvss(&breakdown) {
                Ok((score, severity, _)) => {
                    changes.set_item("cvss_breakdown", breakdown)?;
                    changes.set_item("cvss", score)?;
                    changes.set_item("severity", severity)?;
                }
                Err(e) if e.is_instance_of::<PyValueError>(py) => {
                    errors.push(e.value(py).str()?.to_string())
                }
                Err(e) => return Err(e),
            }
        } else {
            errors.extend(invalid);
        }
    }
    let raw = field(fields, "code_locations")?;
    if let Some(rows) = _normalize_code_locations(&raw)? {
        errors.extend(_validate_code_locations(&rows)?);
        errors.extend(_validate_fix_verification(
            &rows,
            &field(&changes, "fix_verification")?,
        )?);
        changes.set_item("code_locations", rows)?;
    } else if raw.is_truthy()? {
        errors.push(UNUSABLE_LOCATIONS.into());
    }
    let (cve, cwe, invalid) =
        _validate_identifiers(py, optional("cve")?.extract()?, optional("cwe")?.extract()?)?;
    errors.extend(invalid);
    for (key, value) in [("cve", cve), ("cwe", cwe)] {
        if let Some(id) = value.filter(|s| !s.is_empty()) {
            changes.set_item(key, id)?;
        }
    }
    let raw = field(fields, "http_exchange_ids")?;
    let (ids, invalid) = _normalize_http_exchange_ids(&raw)?;
    if !raw.is_none() && invalid.is_empty() {
        changes.set_item("http_exchange_ids", ids.unwrap_or_default())?;
    }
    errors.extend(invalid);
    Ok((changes, errors))
}

#[pyfunction]
pub(super) fn _rate_dependency_revision<'p>(
    report_id: &str,
    matched: &Dict<'p>,
    changes: &Dict<'p>,
) -> PyResult<Option<Dict<'p>>> {
    let py = changes.py();
    let take = |key: &str| changes.call_method1("pop", (key, py.None()));
    let breakdown = take("cvss_breakdown")?;
    let reason = take("contextual_cvss_reasoning")?;
    if breakdown.is_none() && reason.is_none() {
        return Ok(None);
    }
    let old = field(matched, "dependency_metadata")?;
    let metadata = if old.is_truthy()? {
        old.cast::<PyDict>()?.copy()?
    } else {
        PyDict::new(py)
    };
    let invalid =
        if breakdown.is_none() && !field(&metadata, "contextual_cvss_breakdown")?.is_truthy()? {
            Some(REVISION_NO_RATING)
        } else if reason.is_none() {
            Some(REVISION_NO_REASON)
        } else {
            None
        };
    if let Some(message) = invalid {
        return Ok(Some(
            dict!(py,"success"=>false,"error"=>"Validation failed","errors"=>vec![message],"report_id"=>report_id),
        ));
    }
    if !breakdown.is_none() {
        let (score, _, vector) = _calculate_cvss(&breakdown)?;
        metadata.set_item("contextual_cvss_breakdown", breakdown)?;
        metadata.set_item("contextual_cvss_score", score)?;
        metadata.set_item("contextual_cvss_vector", vector)?;
    }
    metadata.set_item(
        "contextual_cvss_reasoning",
        reason.get_item(PySlice::new(py, 0, REASON_LIMIT as isize, 1))?,
    )?;
    changes.set_item("dependency_metadata", metadata)?;
    Ok(None)
}
