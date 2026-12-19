//! Validate supplied report data and construct separate views for comparison
//! and storage. Only explicitly listed fields can reach either view.
use super::dependency::*;
use super::locations::*;
use super::rating::*;
use super::*;

const BASE: &[&str] = &[
    "title",
    "description",
    "impact",
    "target",
    "technical_analysis",
    "remediation_steps",
    "assumptions",
    "fix_verification",
];
const REACH: [&str; 3] = ["not_applicable", "not_reachable", "reachable"];
type Prepared<'p> = (Dict<'p>, Dict<'p>, Vec<String>);

fn project<'p>(input: &Dict<'p>, keys: &[&str]) -> PyResult<Dict<'p>> {
    let out = PyDict::new(input.py());
    for &key in keys {
        out.set_item(key, field(input, key)?)?;
    }
    Ok(out)
}

fn base<'p>(input: &Dict<'p>) -> PyResult<Dict<'p>> {
    let row = project(input, BASE)?;
    for name in ["agent_id", "agent_name"] {
        row.set_item(
            name,
            input
                .get_item(name)?
                .filter(|v| v.is_instance_of::<PyString>()),
        )?;
    }
    Ok(row)
}

fn optional(input: &Dict<'_>, key: &str) -> PyResult<Option<String>> {
    field(input, key)?.extract()
}

fn normalized(input: &Dict<'_>, key: &str) -> PyResult<String> {
    let value = field(input, key)?;
    if !value.is_truthy()? {
        return Ok(String::new());
    }
    value
        .call_method0("strip")?
        .call_method0("lower")?
        .extract()
}

fn choice(
    py: Python<'_>,
    key: &str,
    value: &str,
    options: &[&str],
    errors: &mut Vec<String>,
) -> PyResult<()> {
    if !options.contains(&value) {
        let repr = PyString::new(py, value).repr()?;
        let valid = PyList::new(py, options)?;
        errors.push(format!("Invalid {key}: {repr}. Must be one of: {valid}"));
    }
    Ok(())
}

fn effort(input: &Dict<'_>, row: &Dict<'_>, errors: &mut Vec<String>) -> PyResult<()> {
    let value = normalized(input, "fix_effort")?;
    choice(input.py(), "fix_effort", &value, &EFFORT, errors)?;
    row.set_item("fix_effort", value)
}

fn locations(
    input: &Dict<'_>,
    row: &Dict<'_>,
    strict: bool,
    errors: &mut Vec<String>,
) -> PyResult<()> {
    let raw = field(input, "code_locations")?;
    let parsed = _normalize_code_locations(&raw)?;
    if let Some(locations) = &parsed {
        errors.extend(_validate_code_locations(locations)?);
    } else if strict && raw.is_truthy()? {
        errors.push(UNUSABLE_LOCATIONS.into());
    }
    row.set_item("code_locations", parsed)?;
    errors.extend(_validate_fix_verification(
        &field(row, "code_locations")?,
        &field(row, "fix_verification")?,
    )?);
    Ok(())
}

#[pyfunction]
pub(super) fn _validate_required_text(fields: &Dict<'_>) -> PyResult<Vec<String>> {
    let mut errors = vec![];
    for &(key, message) in REQUIRED {
        if blank(&field(fields, key)?)? {
            errors.push(message.into());
        }
    }
    Ok(errors)
}

fn invalid<'p>(py: Python<'p>, errors: Vec<String>) -> Prepared<'p> {
    (PyDict::new(py), PyDict::new(py), errors)
}

#[pyfunction]
pub(super) fn prepare_finding<'p>(fields: &Dict<'p>) -> PyResult<Prepared<'p>> {
    let py = fields.py();
    let mut errors = _validate_required_text(fields)?;
    let row = base(fields)?;
    for key in [
        "poc_description",
        "poc_script_code",
        "evidence",
        "counterevidence",
        "confidence_rationale",
        "severity_change_conditions",
        "cvss_breakdown",
        "endpoint",
        "method",
        "fix_pr_body",
    ] {
        row.set_item(key, field(fields, key)?)?;
    }
    row.set_item("confidence", normalized(fields, "confidence")?)?;
    errors.extend(_validate_analysis_fields(
        &field(&row, "counterevidence")?,
        &field(&row, "confidence")?,
        &field(&row, "confidence_rationale")?,
        &field(&row, "severity_change_conditions")?,
    )?);
    effort(fields, &row, &mut errors)?;
    let breakdown = field(&row, "cvss_breakdown")?;
    errors.extend(_validate_cvss_breakdown(&breakdown)?);
    locations(fields, &row, false, &mut errors)?;
    let (cve, cwe, id_errors) =
        _validate_identifiers(py, optional(fields, "cve")?, optional(fields, "cwe")?)?;
    errors.extend(id_errors);
    let (ids, id_errors) = _normalize_http_exchange_ids(&field(fields, "http_exchange_ids")?)?;
    errors.extend(id_errors);
    if !errors.is_empty() {
        return Ok(invalid(py, errors));
    }
    let (score, severity, _) = match _calculate_cvss(&breakdown) {
        Ok(r) => r,
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            return Ok(invalid(py, vec![e.value(py).str()?.to_string()]))
        }
        Err(e) => return Err(e),
    };
    row.set_item("severity", severity)?;
    row.set_item("cvss", score)?;
    row.set_item("cve", cve)?;
    row.set_item("cwe", cwe)?;
    row.set_item("http_exchange_ids", ids)?;
    let candidate = project(
        &row,
        &[
            "title",
            "description",
            "impact",
            "target",
            "technical_analysis",
            "poc_description",
            "poc_script_code",
            "endpoint",
            "method",
        ],
    )?;
    Ok((candidate, row, errors))
}

#[pyfunction]
pub(super) fn prepare_dependency<'p>(fields: &Dict<'p>) -> PyResult<Prepared<'p>> {
    let py = fields.py();
    let mut errors = vec![];
    let row = base(fields)?;
    for name in [
        "title",
        "description",
        "target",
        "package_name",
        "installed_version",
        "package_ecosystem",
        "impact",
        "remediation_steps",
        "assumptions",
    ] {
        if blank(&field(fields, name)?)? {
            errors.push(format!("{name} cannot be empty"));
        }
    }
    let cve = _extract_cve(py, &optional(fields, "cve")?.unwrap_or_default())?;
    errors.extend(_validate_cve(py, &cve)?);
    let mut cwe = optional(fields, "cwe")?;
    if let Some(id) = cwe.as_mut().filter(|s| !s.is_empty()) {
        *id = _extract_cwe(py, id)?;
        errors.extend(_validate_cwe(py, id)?);
    }
    effort(fields, &row, &mut errors)?;
    let manifest = optional(fields, "manifest_path")?;
    errors.extend(_validate_manifest_path(py, manifest.as_deref())?);
    locations(fields, &row, true, &mut errors)?;
    let reach = normalized(fields, "reachability")?;
    let proof = optional(fields, "reachability_evidence")?;
    if reach.is_empty() {
        errors.push(REACH_REQUIRED.into());
    } else if !REACH.contains(&reach.as_str()) {
        choice(py, "reachability", &reach, &REACH, &mut errors)?;
    } else if trim(proof.as_deref().unwrap_or_default()).is_empty() {
        errors.push(PROOF_REQUIRED.into());
    }
    let breakdown = field(fields, "contextual_cvss_breakdown")?;
    let reasoning = optional(fields, "contextual_cvss_reasoning")?;
    errors.extend(_validate_contextual_cvss(&breakdown, reasoning.as_deref())?);
    let advisory = field(fields, "advisory_cvss")?;
    errors.extend(_validate_advisory_cvss(&advisory)?);
    if !errors.is_empty() {
        return Ok(invalid(py, errors));
    }
    let (score, severity, contextual, vector) =
        match _resolve_dependency_rating(advisory.extract()?, &breakdown) {
            Ok(r) => r,
            Err(e) if e.is_instance_of::<PyValueError>(py) => {
                return Ok(invalid(py, vec![e.value(py).str()?.to_string()]))
            }
            Err(e) => return Err(e),
        };
    let package = field(fields, "package_name")?.extract::<String>()?;
    let version = field(fields, "installed_version")?.extract::<String>()?;
    let fixed = optional(fields, "fixed_version")?;
    let introduced = optional(fields, "introduced_by")?;
    let path = optional(fields, "dependency_path")?;
    let context_score = contextual.map(|s| pyo3::types::PyFloat::new(py, s).into_any());
    let metadata = _build_dependency_metadata(
        py,
        &package,
        &version,
        optional(fields, "package_ecosystem")?.as_deref(),
        fixed.as_deref(),
        introduced.as_deref(),
        path.as_deref(),
        manifest.as_deref(),
        Some(&reach),
        proof.as_deref(),
        Some(&advisory),
        Some(breakdown.cast()?),
        context_score.as_ref(),
        vector.as_deref(),
        reasoning.as_deref(),
    )?;
    let evidence = _build_dependency_evidence(
        &cve,
        trim(&package),
        trim(&version),
        fixed.as_deref(),
        introduced.as_deref(),
        path.as_deref(),
        Some(&reach),
        proof.as_deref(),
    );
    row.set_item("severity", severity)?;
    row.set_item("evidence", evidence)?;
    row.set_item("cvss", score)?;
    row.set_item("cve", cve)?;
    row.set_item("cwe", cwe)?;
    row.set_item("finding_class", "dependency_cve")?;
    row.set_item("dependency_metadata", metadata)?;
    let candidate = project(
        &row,
        &[
            "title",
            "description",
            "target",
            "cve",
            "dependency_metadata",
            "technical_analysis",
        ],
    )?;
    Ok((candidate, row, errors))
}

#[test]
fn rejected_records_expose_no_partial_data() -> PyResult<()> {
    Python::attach(|py| {
        let fields = PyDict::new(py);
        fields.set_item("unrelated", "private")?;
        for (view, row, errors) in [prepare_finding(&fields)?, prepare_dependency(&fields)?] {
            assert!(view.is_empty() && row.is_empty());
            assert!(errors.len() > 5);
        }
        Ok(())
    })
}

#[pyfunction]
pub(super) fn duplicate_receipt<'p>(
    verdict: &Dict<'p>,
    existing: &Obj<'p>,
    dependency: bool,
) -> PyResult<Dict<'p>> {
    let py = verdict.py();
    let raw = field(verdict, "duplicate_id")?;
    let id = if raw.is_truthy()? {
        raw.str()?.to_string()
    } else {
        String::new()
    };
    let short = id.chars().take(8).collect::<String>();
    let out = dict!(py,"success"=>false,"duplicate_of"=>&id,
        "confidence"=>verdict.call_method1("get",("confidence",0.0))?,
        "reason"=>verdict.call_method1("get",("reason",""))?);
    let error = if dependency {
        format!(
            "Potential duplicate (id={short}...) — do not re-report the same dependency finding"
        )
    } else {
        let mut title = PyString::new(py, "").into_any();
        for item in existing.try_iter()? {
            let item = item?;
            if field(&item, "id")?.eq(&id)? {
                title = item.call_method1("get", ("title", "Unknown"))?;
                break;
            }
        }
        out.set_item("duplicate_title", &title)?;
        format!("Potential duplicate of '{title}' (id={short}...) — do not re-report the same vulnerability")
    };
    out.set_item("error", error)?;
    Ok(out)
}

#[pyfunction]
pub(super) fn creation_receipt<'p>(
    record: &Dict<'p>,
    report_id: &Obj<'p>,
    persisted: bool,
) -> PyResult<Dict<'p>> {
    let py = record.py();
    let dep = record.contains("dependency_metadata")?;
    let label = if dep {
        "Dependency finding"
    } else {
        "Vulnerability report"
    };
    let title = field(record, "title")?;
    let status = if persisted {
        "successfully"
    } else {
        "(not persisted)"
    };
    let out = dict!(py,"success"=>true,"message"=>format!("{label} '{title}' created {status}"));
    if persisted {
        out.set_item("report_id", report_id)?;
        out.set_item("severity", field(record, "severity")?)?;
        if dep {
            out.set_item("cve", field(record, "cve")?)?;
        } else {
            out.set_item("cvss_score", field(record, "cvss")?)?;
        }
    } else {
        out.set_item(
            "warning",
            "Report could not be persisted - report state unavailable",
        )?;
    }
    Ok(out)
}

#[test]
fn comparison_receipts_keep_the_full_id_but_shorten_display_text() -> PyResult<()> {
    Python::attach(|py| {
        let verdict = dict!(py,"duplicate_id"=>"123456789");
        let entry = dict!(py,"id"=>"123456789","title"=>"Example");
        let existing = PyList::new(py, [entry])?;
        let result = duplicate_receipt(&verdict, &existing, false)?;
        assert!(result.as_any().get_item("duplicate_of")?.eq("123456789")?);
        assert!(result.as_any().get_item("duplicate_title")?.eq("Example")?);
        assert!(result.as_any().get_item("error")?.contains("12345678...")?);
        assert!(!duplicate_receipt(&verdict, &existing, true)?.contains("duplicate_title")?);
        Ok(())
    })
}

// SDK functions also contain the context and transient verification state.
// Select only declared fields before handing anything to a worker or store.
const STRUCTURED: &[&str] = &["fix_effort", "cve", "cwe", "code_locations"];
const FINDING: &[&str] = &["confidence", "cvss_breakdown", "http_exchange_ids"];
const PACKAGE: &[&str] = &[
    "package_name",
    "installed_version",
    "package_ecosystem",
    "fixed_version",
    "advisory_cvss",
    "introduced_by",
    "dependency_path",
    "manifest_path",
    "reachability",
    "reachability_evidence",
    "contextual_cvss_breakdown",
    "contextual_cvss_reasoning",
];

fn arguments<'p>(input: &Dict<'p>, keys: impl Iterator<Item = &'static str>) -> PyResult<Dict<'p>> {
    let out = PyDict::new(input.py());
    for key in keys {
        // Missing parameters are schema drift. Never silently discard one.
        out.set_item(key, input.as_any().get_item(key)?)?;
    }
    Ok(out)
}

#[pyfunction(signature=(input,/,*,dependency))]
pub(super) fn creation_arguments<'p>(input: &Dict<'p>, dependency: bool) -> PyResult<Dict<'p>> {
    let common = STRUCTURED.iter().copied().chain(["agent_id", "agent_name"]);
    if dependency {
        arguments(input, common.chain(BASE.iter().chain(PACKAGE).copied()))
    } else {
        arguments(
            input,
            common.chain(
                UPDATE_FIELDS
                    .iter()
                    .chain(FINDING)
                    .copied()
                    .filter(|key| *key != "contextual_cvss_reasoning"),
            ),
        )
    }
}

#[pyfunction]
pub(super) fn revision_arguments<'p>(input: &Dict<'p>) -> PyResult<Dict<'p>> {
    arguments(
        input,
        UPDATE_FIELDS
            .iter()
            .chain(STRUCTURED)
            .chain(FINDING)
            .copied(),
    )
}

// Emit a receipt only after storage confirms the insert. Logging errors
// must never be mistaken for a failed write and trigger another insert.
#[pyfunction]
pub(super) fn stored_receipt<'p>(record: &Dict<'p>, report_id: &Obj<'p>) -> PyResult<Dict<'p>> {
    let logger = edits::logger(record.py())?;
    let severity = field(record, "severity")?;
    if let Some(package) = record.get_item("dependency_metadata")? {
        logger.call_method1(
            "info",
            (
                "Dependency report created: id=%s cve=%s package=%s severity=%s",
                report_id,
                field(record, "cve")?,
                package.get_item("package_name")?,
                severity,
            ),
        )?;
    } else {
        logger.call_method1(
            "info",
            (
                "Vulnerability report created: id=%s severity=%s cvss=%.1f title=%s",
                report_id,
                severity,
                field(record, "cvss")?,
                field(record, "title")?,
            ),
        )?;
    }
    creation_receipt(record, report_id, true)
}

#[test]
fn only_report_fields_cross_the_sdk_boundary() -> PyResult<()> {
    Python::attach(|py| {
        let input = PyDict::new(py);
        for key in UPDATE_FIELDS
            .iter()
            .chain(STRUCTURED)
            .chain(FINDING)
            .chain(PACKAGE)
            .chain(["agent_id", "agent_name", "ctx", "http_exchange_errors"].iter())
        {
            input.set_item(key, key)?;
        }
        let revision = revision_arguments(&input)?;
        assert_eq!(revision.len(), 25);
        assert!(revision.contains("contextual_cvss_reasoning")? && !revision.contains("agent_id")?);
        for dependency in [true, false] {
            let params = creation_arguments(&input, dependency)?;
            assert!(params.contains("agent_id")? && !params.contains("ctx")?);
            assert!(!params.contains("http_exchange_errors")?);
            assert_eq!(params.contains("http_exchange_ids")?, !dependency);
            assert_eq!(params.contains("package_name")?, dependency);
        }
        Ok(())
    })
}
