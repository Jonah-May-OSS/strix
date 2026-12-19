//! Record supplied findings and read previously stored reports. Synchronous
//! validation and receipts live in strix.report.metadata.
#[path = "../../../await_sdk.rs"]
mod await_sdk;
use await_sdk::wait;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PySet, PyString},
};

type Object = Py<PyAny>;
type Row = Py<PyDict>;
type Module<'p> = Bound<'p, PyModule>;
const TOOL: &str = "strix.tools.reporting.tool";
const UNVERIFIED:&str="http_exchange_ids were stored without verification because the proxy project did not respond in time. Ids that do not exist in the project will not render as evidence.";
fn metadata(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.report.metadata")
}
fn log_error(py: Python<'_>, level: &str, message: &str, error: &PyErr) -> PyResult<()> {
    let opts = PyDict::new(py);
    opts.set_item("exc_info", error.value(py))?;
    py.import(TOOL)?
        .getattr("logger")?
        .call_method(level, (message,), Some(&opts))?;
    Ok(())
}

type Verified = (Option<Vec<String>>, Vec<String>, Option<&'static str>);
#[pyfunction]
async fn _verify_http_exchange_ids(ctx: Object, raw: Object) -> PyResult<Verified> {
    let (ids, errors): (Option<Vec<String>>, Vec<String>) = Python::attach(|py| {
        metadata(py)?
            .call_method1("_normalize_http_exchange_ids", (raw,))?
            .extract()
    })?;
    if !errors.is_empty() || ids.as_ref().is_none_or(Vec::is_empty) {
        return Ok((ids, errors, None));
    }
    let operation = Python::attach(|py| {
        py.import(TOOL)?
            .call_method1("existing_request_ids", (ctx, &ids))
            .map(Bound::unbind)
    });
    let result = match operation {
        Ok(op) => wait(op).await,
        Err(err) => Err(err),
    };
    let existing = match result {
        Ok(value) => value,
        Err(err) => {
            return Python::attach(|py| {
                if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    return Err(err);
                }
                log_error(
                    py,
                    "warning",
                    "Could not verify HTTP exchange IDs against the current Caido project",
                    &err,
                )?;
                Ok((ids, vec![], Some(UNVERIFIED)))
            })
        }
    };
    Python::attach(|py| {
        let mut missing = Vec::new();
        for id in ids.iter().flatten() {
            if !existing.bind(py).contains(id)? {
                missing.push(id.as_str());
            }
        }
        if missing.is_empty() {
            Ok((ids, vec![], None))
        } else {
            Ok((
                None,
                vec![format!(
                    "http_exchange_ids do not exist in the current proxy project: {}",
                    missing.join(", ")
                )],
                None,
            ))
        }
    })
}

#[pyfunction]
async fn _check_duplicate_of_filed(
    report_state: Object,
    candidate: Row,
) -> PyResult<(Object, Object)> {
    let (checked, mut verdict) = Python::attach(|py| -> PyResult<_> {
        Ok((
            PySet::empty(py)?.unbind(),
            PyDict::new(py).into_any().unbind(),
        ))
    })?;
    loop {
        let (existing, batch) = Python::attach(|py| -> PyResult<_> {
            let existing = report_state.call_method0(py, "get_existing_vulnerabilities")?;
            let rows = PyList::empty(py);
            for row in existing.bind(py).try_iter()? {
                let row = row?;
                let id = row.call_method1("get", ("id",))?;
                if !checked.bind(py).contains(&id)? {
                    rows.append(row)?;
                }
            }
            if rows.is_empty() {
                return Ok((existing, None));
            }
            let call = py
                .import("strix.report.dedupe")?
                .call_method1("check_duplicate", (&candidate, &rows))?;
            Ok((existing, Some((call.unbind(), rows.unbind()))))
        })?;
        let Some((operation, rows)) = batch else {
            return Ok((verdict, existing));
        };
        verdict = wait(operation).await?;
        let duplicate = Python::attach(|py| -> PyResult<bool> {
            if verdict
                .bind(py)
                .call_method1("get", ("is_duplicate",))?
                .is_truthy()?
            {
                return Ok(true);
            }
            for row in rows.bind(py).iter() {
                checked.bind(py).add(row.call_method1("get", ("id",))?)?;
            }
            Ok(false)
        })?;
        if duplicate {
            return Ok((verdict, existing));
        }
    }
}

enum Receipt {
    Ready(Object),
    Stored(Object),
}
async fn insert(candidate: Row, record: &Row, dependency: bool, kind: &str) -> PyResult<Receipt> {
    let state = Python::attach(|py| {
        py.import("strix.report.state")?
            .call_method0("get_global_report_state")
            .map(Bound::unbind)
    })?;
    if Python::attach(|py| state.is_none(py)) {
        return Python::attach(|py| {
            py.import(TOOL)?.getattr("logger")?.call_method1(
                "warning",
                ("No global report state; %s report not persisted", kind),
            )?;
            Ok(Receipt::Ready(
                metadata(py)?
                    .call_method1("creation_receipt", (record, py.None(), false))?
                    .unbind(),
            ))
        });
    }
    // Do not schedule another task between the final comparison and insertion.
    let current = Python::attach(|py| state.clone_ref(py));
    let (verdict, existing) = _check_duplicate_of_filed(current, candidate).await?;
    Python::attach(|py| {
        if verdict
            .bind(py)
            .call_method1("get", ("is_duplicate",))?
            .is_truthy()?
        {
            return Ok(Receipt::Ready(
                metadata(py)?
                    .call_method1("duplicate_receipt", (verdict, existing, dependency))?
                    .unbind(),
            ));
        }
        Ok(Receipt::Stored(
            state
                .bind(py)
                .call_method("add_vulnerability_report", (), Some(record.bind(py)))?
                .unbind(),
        ))
    })
}

fn invalid(py: Python<'_>, errors: Vec<String>) -> PyResult<Object> {
    let out = PyDict::new(py);
    out.set_item("success", false)?;
    out.set_item("error", "Validation failed")?;
    out.set_item("errors", errors)?;
    Ok(out.into_any().unbind())
}

#[pyfunction]
async fn _persist_finding(candidate: Row, record: Row, errors: Vec<String>) -> PyResult<Object> {
    if !errors.is_empty() {
        return Python::attach(|py| invalid(py, errors));
    }
    let dependency = Python::attach(|py| record.bind(py).contains("dependency_metadata"))?;
    let kind = if dependency {
        "dependency"
    } else {
        "vulnerability"
    };
    let inserted = insert(candidate, &record, dependency, kind).await;
    Python::attach(|py| match inserted {
        Ok(Receipt::Ready(value)) => Ok(value),
        Ok(Receipt::Stored(id)) => metadata(py)?
            .call_method1("stored_receipt", (record, id))
            .map(Bound::unbind),
        Err(err) => {
            if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                return Err(err);
            }
            log_error(
                py,
                "exception",
                &format!("create_{kind}_report persistence failed"),
                &err,
            )?;
            let out = PyDict::new(py);
            out.set_item("success", false)?;
            out.set_item("error",format!("Failed to create {kind} report: {}. The finding was not stored; file it again.",err.value(py).str()?))?;
            Ok(out.into_any().unbind())
        }
    })
}

async fn create(input: Row, dependency: bool) -> PyResult<Object> {
    let prepare = if dependency {
        "prepare_dependency"
    } else {
        "prepare_finding"
    };
    let (candidate, record, errors) = Python::attach(|py| {
        metadata(py)?
            .call_method1(prepare, (input,))?
            .extract::<(Row, Row, Vec<String>)>()
    })?;
    _persist_finding(candidate, record, errors).await
}

#[pyfunction]
async fn _report_result(name: String, ctx: Object, data: Row) -> PyResult<Object> {
    let mut warning = None;
    if matches!(
        name.as_str(),
        "create_vulnerability_report" | "update_vulnerability_report"
    ) {
        let (context, raw) = Python::attach(|py| -> PyResult<_> {
            Ok((
                ctx.clone_ref(py),
                data.bind(py)
                    .as_any()
                    .get_item("http_exchange_ids")?
                    .unbind(),
            ))
        })?;
        let (ids, errors, notice) = _verify_http_exchange_ids(context, raw).await?;
        if !errors.is_empty() {
            return Python::attach(|py| invalid(py, errors));
        }
        Python::attach(|py| data.bind(py).set_item("http_exchange_ids", ids))?;
        warning = notice;
    }
    let (id, author) = Python::attach(|py| {
        py.import("strix.storage")?
            .call_method1("record_author", (ctx,))?
            .extract::<(Object, Object)>()
    })?;
    if !matches!(
        name.as_str(),
        "create_vulnerability_report" | "create_dependency_report"
    ) {
        let op = Python::attach(|py| {
            let read = metadata(py)?.getattr("saved_report")?;
            py.import("asyncio")?
                .call_method1("to_thread", (read, name, data, id, author, warning))
                .map(Bound::unbind)
        })?;
        return wait(op).await;
    }
    let dependency = name == "create_dependency_report";
    let input = Python::attach(|py| {
        let data = data.bind(py);
        data.set_item("agent_id", id)?;
        data.set_item("agent_name", author)?;
        let options = PyDict::new(py);
        options.set_item("dependency", dependency)?;
        metadata(py)?
            .call_method("creation_arguments", (data,), Some(&options))?
            .extract::<Row>()
            .map_err(PyErr::from)
    })?;
    let result = create(input, dependency).await?;
    Python::attach(|py| {
        metadata(py)?
            .call_method1("_with_warning", (result, warning))
            .map(Bound::unbind)
    })
}

#[pyfunction]
async fn _dispatch(name: String, ctx: Object, data: Row) -> PyResult<String> {
    let result = _report_result(name, ctx, data).await?;
    Python::attach(|py| {
        let opts = PyDict::new(py);
        opts.set_item("default", py.get_type::<PyString>())?;
        opts.set_item("ensure_ascii", false)?;
        py.import("json")?
            .call_method("dumps", (result,), Some(&opts))?
            .extract()
    })
}
#[allow(clippy::too_many_arguments)]
#[pyfunction(signature=(*,title,description,impact,target,technical_analysis,poc_description,poc_script_code,remediation_steps,evidence,assumptions,counterevidence,confidence,severity_change_conditions,fix_effort,cvss_breakdown,endpoint,method,cve,cwe,code_locations,http_exchange_ids=None,confidence_rationale=None,fix_verification=None,fix_pr_body=None,agent_id=None,agent_name=None))]
async fn _do_create(
    title: Object,
    description: Object,
    impact: Object,
    target: Object,
    technical_analysis: Object,
    poc_description: Object,
    poc_script_code: Object,
    remediation_steps: Object,
    evidence: Object,
    assumptions: Object,
    counterevidence: Object,
    confidence: Object,
    severity_change_conditions: Object,
    fix_effort: Object,
    cvss_breakdown: Object,
    endpoint: Object,
    method: Object,
    cve: Object,
    cwe: Object,
    code_locations: Object,
    http_exchange_ids: Option<Object>,
    confidence_rationale: Option<Object>,
    fix_verification: Option<Object>,
    fix_pr_body: Option<Object>,
    agent_id: Option<Object>,
    agent_name: Option<Object>,
) -> PyResult<Object> {
    let input = Python::attach(|py| -> PyResult<Row> {
        let input = PyDict::new(py);
        input.set_item("title", title)?;
        input.set_item("description", description)?;
        input.set_item("impact", impact)?;
        input.set_item("target", target)?;
        input.set_item("technical_analysis", technical_analysis)?;
        input.set_item("poc_description", poc_description)?;
        input.set_item("poc_script_code", poc_script_code)?;
        input.set_item("remediation_steps", remediation_steps)?;
        input.set_item("evidence", evidence)?;
        input.set_item("assumptions", assumptions)?;
        input.set_item("counterevidence", counterevidence)?;
        input.set_item("confidence", confidence)?;
        input.set_item("severity_change_conditions", severity_change_conditions)?;
        input.set_item("fix_effort", fix_effort)?;
        input.set_item("cvss_breakdown", cvss_breakdown)?;
        input.set_item("endpoint", endpoint)?;
        input.set_item("method", method)?;
        input.set_item("cve", cve)?;
        input.set_item("cwe", cwe)?;
        input.set_item("code_locations", code_locations)?;
        input.set_item("http_exchange_ids", http_exchange_ids)?;
        input.set_item("confidence_rationale", confidence_rationale)?;
        input.set_item("fix_verification", fix_verification)?;
        input.set_item("fix_pr_body", fix_pr_body)?;
        input.set_item("agent_id", agent_id)?;
        input.set_item("agent_name", agent_name)?;
        Ok(input.unbind())
    })?;
    create(input, false).await
}
#[allow(clippy::too_many_arguments)]
#[pyfunction(signature=(*,title,description,target,cve,package_name,installed_version,impact,remediation_steps,assumptions,package_ecosystem,fixed_version,cwe,advisory_cvss,technical_analysis,fix_effort,introduced_by=None,dependency_path=None,manifest_path=None,reachability=None,reachability_evidence=None,code_locations=None,fix_verification=None,contextual_cvss_breakdown=None,contextual_cvss_reasoning=None,agent_id=None,agent_name=None))]
async fn _do_create_dependency(
    title: Object,
    description: Object,
    target: Object,
    cve: Object,
    package_name: Object,
    installed_version: Object,
    impact: Object,
    remediation_steps: Object,
    assumptions: Object,
    package_ecosystem: Object,
    fixed_version: Object,
    cwe: Object,
    advisory_cvss: Object,
    technical_analysis: Object,
    fix_effort: Object,
    introduced_by: Option<Object>,
    dependency_path: Option<Object>,
    manifest_path: Option<Object>,
    reachability: Option<Object>,
    reachability_evidence: Option<Object>,
    code_locations: Option<Object>,
    fix_verification: Option<Object>,
    contextual_cvss_breakdown: Option<Object>,
    contextual_cvss_reasoning: Option<Object>,
    agent_id: Option<Object>,
    agent_name: Option<Object>,
) -> PyResult<Object> {
    let input = Python::attach(|py| -> PyResult<Row> {
        let input = PyDict::new(py);
        input.set_item("title", title)?;
        input.set_item("description", description)?;
        input.set_item("target", target)?;
        input.set_item("cve", cve)?;
        input.set_item("package_name", package_name)?;
        input.set_item("installed_version", installed_version)?;
        input.set_item("impact", impact)?;
        input.set_item("remediation_steps", remediation_steps)?;
        input.set_item("assumptions", assumptions)?;
        input.set_item("package_ecosystem", package_ecosystem)?;
        input.set_item("fixed_version", fixed_version)?;
        input.set_item("cwe", cwe)?;
        input.set_item("advisory_cvss", advisory_cvss)?;
        input.set_item("technical_analysis", technical_analysis)?;
        input.set_item("fix_effort", fix_effort)?;
        input.set_item("introduced_by", introduced_by)?;
        input.set_item("dependency_path", dependency_path)?;
        input.set_item("manifest_path", manifest_path)?;
        input.set_item("reachability", reachability)?;
        input.set_item("reachability_evidence", reachability_evidence)?;
        input.set_item("code_locations", code_locations)?;
        input.set_item("fix_verification", fix_verification)?;
        input.set_item("contextual_cvss_breakdown", contextual_cvss_breakdown)?;
        input.set_item("contextual_cvss_reasoning", contextual_cvss_reasoning)?;
        input.set_item("agent_id", agent_id)?;
        input.set_item("agent_name", agent_name)?;
        Ok(input.unbind())
    })?;
    create(input, true).await
}

// Importing the report package alone should not load the provider stack.
#[pyfunction]
fn __getattr__<'py>(py: Python<'py>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    if name == "existing_request_ids" {
        return py.import("strix.tools.proxy.tools")?.getattr(name);
    }
    Err(pyo3::exceptions::PyAttributeError::new_err(format!(
        "module '{TOOL}' has no attribute '{name}'"
    )))
}

#[pymodule(gil_used = true)]
fn reporting(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, TOOL)?;
    m.setattr("__package__", "strix.tools.reporting")?;
    let meta = metadata(py)?;
    m.add(
        "logger",
        py.import("logging")?.call_method1("getLogger", (TOOL,))?,
    )?;
    m.add("_HTTP_EXCHANGE_UNVERIFIED_WARNING", UNVERIFIED)?;
    m.add_function(wrap_pyfunction!(__getattr__, &m)?)?;
    m.add(
        "_caller_identity",
        py.import("strix.storage")?.getattr("record_author")?,
    )?;
    for field in [
        "_VALID_CONFIDENCE",
        "_VALID_FIX_EFFORT",
        "_build_dependency_evidence",
        "_build_dependency_metadata",
        "_calculate_cvss",
        "_collect_update_changes",
        "_dependency_severity",
        "_do_get_report",
        "_do_list_reports",
        "_extract_cve",
        "_extract_cwe",
        "_finding_class_of",
        "_normalize_code_locations",
        "_normalize_http_exchange_ids",
        "_rate_dependency_revision",
        "_resolve_dependency_rating",
        "_validate_advisory_cvss",
        "_validate_analysis_fields",
        "_validate_code_locations",
        "_validate_contextual_cvss",
        "_validate_cve",
        "_validate_cvss_breakdown",
        "_validate_cwe",
        "_validate_fix_verification",
        "_validate_identifiers",
        "_validate_manifest_path",
        "_with_warning",
        "_validate_required_text",
        "_do_update",
        "_do_delete",
    ] {
        m.add(field, meta.getattr(field)?)?;
    }
    m.add_function(wrap_pyfunction!(_verify_http_exchange_ids, &m)?)?;
    m.add_function(wrap_pyfunction!(_check_duplicate_of_filed, &m)?)?;
    m.add_function(wrap_pyfunction!(_persist_finding, &m)?)?;
    m.add_function(wrap_pyfunction!(_do_create, &m)?)?;
    m.add_function(wrap_pyfunction!(_do_create_dependency, &m)?)?;
    m.add_function(wrap_pyfunction!(_report_result, &m)?)?;
    m.add_function(wrap_pyfunction!(_dispatch, &m)?)?;
    for name in [
        "create_vulnerability_report",
        "update_vulnerability_report",
        "delete_vulnerability_report",
        "create_dependency_report",
        "list_reports",
        "get_report",
    ] {
        m.add(
            name,
            meta.call_method1("report_tool", (name, m.getattr("_dispatch")?))?,
        )?;
    }
    parent.add("tool", &m)?;
    py.import("sys")?.getattr("modules")?.set_item(TOOL, m)
}

#[test]
fn absent_evidence_requires_no_context() -> PyResult<()> {
    Python::attach(|py| {
        let op = wrap_pyfunction!(_verify_http_exchange_ids, py)?.call1((py.None(), py.None()))?;
        let result = py.import("asyncio")?.call_method1("run", (op,))?;
        assert!(result.get_item(0)?.is_none());
        assert!(!result.get_item(1)?.is_truthy()?);
        assert!(result.get_item(2)?.is_none());
        Ok(())
    })
}
