//! Keep validation and vector order together. Scoring is delegated to
//! the same CVSS3 implementation used by the SDK.
use super::*;
use pyo3::exceptions::PyException;

const METRICS: [(&str, &str, &str); 8] = [
    ("attack_vector", "AV", "NALP"),
    ("attack_complexity", "AC", "LH"),
    ("privileges_required", "PR", "NLH"),
    ("user_interaction", "UI", "NR"),
    ("scope", "S", "UC"),
    ("confidentiality", "C", "NLH"),
    ("integrity", "I", "NLH"),
    ("availability", "A", "NLH"),
];

fn validate(row: &Obj<'_>, prefix: &str) -> PyResult<Vec<String>> {
    let mut errors = vec![];
    for (name, _, choices) in METRICS {
        let value = field(row, name)?;
        let options = PyList::new(
            row.py(),
            choices.chars().map(|c| c.to_string()).collect::<Vec<_>>(),
        )?;
        if !options.contains(&value)? {
            errors.push(format!(
                "Invalid {prefix}{name}: {value}. Must be one of: {options}"
            ));
        }
    }
    Ok(errors)
}

#[pyfunction]
pub(super) fn _validate_cvss_breakdown(breakdown: &Obj<'_>) -> PyResult<Vec<String>> {
    if !breakdown.is_instance_of::<PyDict>() || !breakdown.is_truthy()? {
        return Ok(vec![
            "cvss_breakdown: must be an object with the 8 CVSS metrics".into(),
        ]);
    }
    validate(breakdown, "")
}

#[pyfunction]
pub(super) fn _validate_contextual_cvss(
    breakdown: &Obj<'_>,
    reasoning: Option<&str>,
) -> PyResult<Vec<String>> {
    let mut errors = if breakdown.is_truthy()? {
        validate(breakdown, "contextual_cvss_breakdown ")?
    } else {
        vec![MISSING_BREAKDOWN.into()]
    };
    if trim(reasoning.unwrap_or_default()).is_empty() {
        errors.push(MISSING_REASONING.into());
    }
    Ok(errors)
}

#[pyfunction]
pub(super) fn _calculate_cvss(breakdown: &Obj<'_>) -> PyResult<(f64, String, String)> {
    let py = breakdown.py();
    let class = py.import("cvss")?.getattr("CVSS3")?;
    let mut vector = String::from("CVSS:3.1");
    for (name, code, _) in METRICS {
        vector.push_str(&format!("/{code}:{}", breakdown.get_item(name)?));
    }
    let rating = (|| -> PyResult<(f64, String)> {
        let cvss = class.call1((&vector,))?;
        Ok((
            cvss.call_method0("scores")?.get_item(0)?.extract()?,
            cvss.call_method0("severities")?
                .get_item(0)?
                .call_method0("lower")?
                .extract()?,
        ))
    })();
    let (score, severity) = rating.map_err(|e| {
        if !e.is_instance_of::<PyException>(py) {
            return e;
        }
        let error = PyValueError::new_err(format!(
            "Failed to calculate CVSS for validated vector: {vector}"
        ));
        error.set_cause(py, Some(e));
        error
    })?;
    Ok((
        score,
        if severity == "none" {
            "info".into()
        } else {
            severity
        },
        vector,
    ))
}

#[pyfunction]
pub(super) fn _dependency_severity(advisory_cvss: Option<f64>) -> (f64, &'static str) {
    let Some(value) = advisory_cvss else {
        return (0.0, "info");
    };
    let score = if value.is_nan() {
        10.0
    } else {
        value.clamp(0.0, 10.0)
    };
    let severity = if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else {
        "low"
    };
    (score, severity)
}

#[pyfunction]
pub(super) fn _validate_advisory_cvss(advisory_cvss: &Obj<'_>) -> PyResult<Option<String>> {
    if advisory_cvss.is_none() {
        return Ok(Some(MISSING_SCORE.into()));
    }
    if !(advisory_cvss.ge(0)? && advisory_cvss.le(10)?) {
        return Ok(Some(format!(
            "advisory_cvss must be between 0.0 and 10.0, got {advisory_cvss}"
        )));
    }
    Ok(None)
}

type Rating = (f64, String, Option<f64>, Option<String>);
#[pyfunction]
pub(super) fn _resolve_dependency_rating(
    advisory_cvss: Option<f64>,
    contextual_cvss_breakdown: &Obj<'_>,
) -> PyResult<Rating> {
    if contextual_cvss_breakdown.is_truthy()? {
        let (score, severity, vector) = _calculate_cvss(contextual_cvss_breakdown)?;
        Ok((score, severity, Some(score), Some(vector)))
    } else {
        let (score, severity) = _dependency_severity(advisory_cvss);
        Ok((score, severity.into(), None, None))
    }
}

#[test]
fn advisory_boundaries_preserve_zero_and_missing_distinction() {
    for (value, expected) in [
        (None, "info"),
        (Some(0.0), "low"),
        (Some(4.0), "medium"),
        (Some(7.0), "high"),
        (Some(9.0), "critical"),
        (Some(10.0), "critical"),
    ] {
        assert_eq!(_dependency_severity(value).1, expected);
    }
}
