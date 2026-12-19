//! Report source locations and identifier syntax. No filesystem access.
use super::*;
use pyo3::types::PyInt;
use std::collections::HashSet;

#[pyfunction]
pub(super) fn _validate_file_path(path: &str) -> Option<String> {
    if trim(path).is_empty() {
        Some("file path cannot be empty".into())
    } else if path.starts_with('/') {
        Some(format!(
            "file path must be relative, got absolute: '{path}'"
        ))
    } else if path.split('/').any(|s| s == "..") {
        Some(format!("file path must not contain '..': '{path}'"))
    } else {
        None
    }
}

#[pyfunction]
pub(super) fn _validate_manifest_path(
    py: Python<'_>,
    manifest_path: Option<&str>,
) -> PyResult<Option<String>> {
    let path = trim(manifest_path.unwrap_or_default());
    if path.is_empty() {
        return Ok(Some(MISSING_MANIFEST.into()));
    }
    if path.starts_with('/')
        || path.contains('\\')
        || path.split('/').next().is_some_and(|s| s.ends_with(':'))
    {
        return Ok(Some(format!(
            "manifest_path must be a relative path within the repository, got {}",
            PyString::new(py, path).repr()?
        )));
    }
    if path.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Ok(Some(format!(
            "manifest_path must not contain empty, '.', or '..' segments, got {}",
            PyString::new(py, path).repr()?
        )));
    }
    Ok(None)
}

#[pyfunction]
pub(super) fn _normalize_code_locations<'p>(raw: &Obj<'p>) -> PyResult<Option<Bound<'p, PyList>>> {
    if !raw.is_truthy()? {
        return Ok(None);
    }
    let py = raw.py();
    let cleaned = PyList::empty(py);
    for loc in raw.try_iter()? {
        let loc = loc?;
        let row = PyDict::new(py);
        for key in [
            "file",
            "start_line",
            "end_line",
            "snippet",
            "label",
            "fix_before",
            "fix_after",
        ] {
            if !loc.contains(key)? {
                continue;
            }
            let value = loc.get_item(key)?;
            if value.is_none() {
                continue;
            }
            if matches!(key, "start_line" | "end_line") {
                match py.get_type::<PyInt>().call1((value,)) {
                    Ok(number) => row.set_item(key, number)?,
                    Err(e)
                        if e.is_instance_of::<PyValueError>(py)
                            || e.is_instance_of::<PyTypeError>(py) =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let text = value.str()?;
                let text = if matches!(key, "snippet" | "fix_before" | "fix_after") {
                    text.call_method1("strip", ("\n",))?
                } else {
                    text.call_method0("strip")?
                };
                if text.is_truthy()? {
                    row.set_item(key, text)?;
                }
            }
        }
        if row.contains("file")? && row.contains("start_line")? {
            cleaned.append(row)?;
        }
    }
    Ok((!cleaned.is_empty()).then_some(cleaned))
}

#[pyfunction]
pub(super) fn _validate_code_locations(locations: &Obj<'_>) -> PyResult<Vec<String>> {
    let mut errors = vec![];
    for (index, row) in locations.try_iter()?.enumerate() {
        let row = row?;
        let prefix = format!("code_locations[{index}]");
        let file = row.call_method1("get", ("file", ""))?;
        let path = if file.is_truthy()? {
            file.extract::<String>()?
        } else {
            String::new()
        };
        if let Some(err) = _validate_file_path(&path) {
            errors.push(format!("{prefix}: {err}"));
        }
        let start = field(&row, "start_line")?;
        let end = field(&row, "end_line")?;
        if !start.is_instance_of::<PyInt>() || start.lt(1)? {
            errors.push(format!("{prefix}: start_line must be a positive integer"));
        }
        if end.is_none() {
            errors.push(format!("{prefix}: end_line is required"));
        } else if !end.is_instance_of::<PyInt>() || end.lt(1)? {
            errors.push(format!("{prefix}: end_line must be a positive integer"));
        } else if start.is_instance_of::<PyInt>() && end.lt(&start)? {
            errors.push(format!(
                "{prefix}: end_line ({end}) must be >= start_line ({start})"
            ));
        }
    }
    Ok(errors)
}

#[pyfunction]
pub(super) fn _validate_fix_verification(
    locations: &Obj<'_>,
    fix_verification: &Obj<'_>,
) -> PyResult<Vec<String>> {
    if locations.is_truthy()? && blank(fix_verification)? {
        for row in locations.try_iter()? {
            if field(&row?, "fix_after")?.is_truthy()? {
                return Ok(vec![FIX_VERIFICATION.into()]);
            }
        }
    }
    Ok(vec![])
}

// Use Python's Unicode decimal character classes and end-of-line semantics.
fn extract(py: Python<'_>, pattern: &str, value: &str) -> PyResult<String> {
    let hit = py.import("re")?.call_method1("search", (pattern, value))?;
    if hit.is_none() {
        Ok(trim(value).to_owned())
    } else {
        hit.call_method1("group", (0,))?.extract()
    }
}
#[pyfunction]
pub(super) fn _extract_cve(py: Python<'_>, cve: &str) -> PyResult<String> {
    extract(py, r"CVE-\d{4}-\d{4,}", cve)
}
#[pyfunction]
pub(super) fn _extract_cwe(py: Python<'_>, cwe: &str) -> PyResult<String> {
    extract(py, r"CWE-\d+", cwe)
}
#[pyfunction]
pub(super) fn _validate_cve(py: Python<'_>, cve: &str) -> PyResult<Option<String>> {
    Ok(py
        .import("re")?
        .call_method1("match", (r"^CVE-\d{4}-\d{4,}$", cve))?
        .is_none()
        .then(|| format!("invalid CVE format: '{cve}' (expected 'CVE-YYYY-NNNNN')")))
}
#[pyfunction]
pub(super) fn _validate_cwe(py: Python<'_>, cwe: &str) -> PyResult<Option<String>> {
    Ok(py
        .import("re")?
        .call_method1("match", (r"^CWE-\d+$", cwe))?
        .is_none()
        .then(|| format!("invalid CWE format: '{cwe}' (expected 'CWE-NNN')")))
}

type Identifiers = (Option<String>, Option<String>, Vec<String>);
#[pyfunction]
pub(super) fn _validate_identifiers(
    py: Python<'_>,
    mut cve: Option<String>,
    mut cwe: Option<String>,
) -> PyResult<Identifiers> {
    let mut errors = vec![];
    if let Some(id) = cve.as_mut().filter(|s| !s.is_empty()) {
        *id = _extract_cve(py, id)?;
        errors.extend(_validate_cve(py, id)?);
    }
    if let Some(id) = cwe.as_mut().filter(|s| !s.is_empty()) {
        *id = _extract_cwe(py, id)?;
        errors.extend(_validate_cwe(py, id)?);
    }
    Ok((cve, cwe, errors))
}

#[pyfunction]
pub(super) fn _normalize_http_exchange_ids(
    raw: &Obj<'_>,
) -> PyResult<(Option<Vec<String>>, Vec<String>)> {
    if raw.is_none() {
        return Ok((None, vec![]));
    }
    let Ok(values) = raw.cast::<PyList>() else {
        return Ok((
            None,
            vec!["http_exchange_ids must be a list of proxy request ids".into()],
        ));
    };
    let mut ids = vec![];
    let mut errors = vec![];
    let mut seen = HashSet::new();
    for (i, value) in values.iter().enumerate() {
        if !value.is_instance_of::<PyString>() {
            errors.push(format!("http_exchange_ids[{i}] must be a string"));
            continue;
        }
        let text = value.extract::<String>()?;
        let id = trim(&text);
        let error = if id.is_empty() {
            "cannot be empty"
        } else if id.chars().count() > 128 {
            "must be 128 characters or fewer"
        } else if !id.bytes().all(|b| b.is_ascii_graphic()) {
            "must contain only visible ASCII characters"
        } else if !id.bytes().all(|b| b.is_ascii_digit()) {
            "must be a numeric proxy request id"
        } else {
            if seen.insert(id.to_owned()) {
                ids.push(id.to_owned());
                if ids.len() > 10 {
                    errors.push(
                        "http_exchange_ids can contain at most 10 distinct request ids".into(),
                    );
                    break;
                }
            }
            continue;
        };
        errors.push(format!("http_exchange_ids[{i}] {error}"));
    }
    Ok((Some(ids), errors))
}
