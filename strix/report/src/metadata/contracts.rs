//! Report SDK contracts. Keep the ordered field specifications and their
//! documentation together so schema generation never needs Python source.
use super::*;

#[derive(Clone, Copy)]
enum Field {
    Text,
    OptionalText,
    Low,
    Flag,
    Score,
    Breakdown,
    OptionalBreakdown,
    Locations,
    Ids,
}

struct Contract {
    timeout: u32,
    strict: bool,
    fields: &'static [(&'static str, Field)],
    documentation: &'static str,
}

fn contract(name: &str) -> PyResult<Contract> {
    use Field::*;
    Ok(match name {
        "create_vulnerability_report" => Contract {
            timeout: 180,
            strict: false,
            documentation: include_str!("contracts/create_vulnerability_report.md"),
            fields: &[
                ("title", Text),
                ("description", Text),
                ("impact", Text),
                ("target", Text),
                ("technical_analysis", Text),
                ("poc_description", Text),
                ("poc_script_code", Text),
                ("remediation_steps", Text),
                ("evidence", Text),
                ("assumptions", Text),
                ("counterevidence", Text),
                ("confidence", Text),
                ("severity_change_conditions", Text),
                ("fix_effort", Text),
                ("cvss_breakdown", Breakdown),
                ("endpoint", OptionalText),
                ("method", OptionalText),
                ("cve", OptionalText),
                ("cwe", OptionalText),
                ("code_locations", Locations),
                ("http_exchange_ids", Ids),
                ("confidence_rationale", OptionalText),
                ("fix_verification", OptionalText),
                ("fix_pr_body", OptionalText),
            ],
        },
        "update_vulnerability_report" => Contract {
            timeout: 60,
            strict: false,
            documentation: include_str!("contracts/update_vulnerability_report.md"),
            fields: &[
                ("report_id", Text),
                ("update_reason", Text),
                ("title", OptionalText),
                ("description", OptionalText),
                ("impact", OptionalText),
                ("target", OptionalText),
                ("technical_analysis", OptionalText),
                ("poc_description", OptionalText),
                ("poc_script_code", OptionalText),
                ("remediation_steps", OptionalText),
                ("evidence", OptionalText),
                ("assumptions", OptionalText),
                ("counterevidence", OptionalText),
                ("confidence", OptionalText),
                ("confidence_rationale", OptionalText),
                ("severity_change_conditions", OptionalText),
                ("fix_effort", OptionalText),
                ("cvss_breakdown", OptionalBreakdown),
                ("endpoint", OptionalText),
                ("method", OptionalText),
                ("cve", OptionalText),
                ("cwe", OptionalText),
                ("code_locations", Locations),
                ("http_exchange_ids", Ids),
                ("fix_verification", OptionalText),
                ("fix_pr_body", OptionalText),
                ("contextual_cvss_reasoning", OptionalText),
            ],
        },
        "delete_vulnerability_report" => Contract {
            timeout: 60,
            strict: true,
            documentation: include_str!("contracts/delete_vulnerability_report.md"),
            fields: &[("report_id", Text), ("delete_reason", Text)],
        },
        "create_dependency_report" => Contract {
            timeout: 180,
            strict: false,
            documentation: include_str!("contracts/create_dependency_report.md"),
            fields: &[
                ("title", Text),
                ("description", Text),
                ("target", Text),
                ("cve", Text),
                ("package_name", Text),
                ("installed_version", Text),
                ("advisory_cvss", Score),
                ("impact", Text),
                ("remediation_steps", Text),
                ("assumptions", Text),
                ("package_ecosystem", Text),
                ("manifest_path", OptionalText),
                ("fixed_version", OptionalText),
                ("cwe", OptionalText),
                ("technical_analysis", OptionalText),
                ("fix_effort", Low),
                ("introduced_by", OptionalText),
                ("dependency_path", OptionalText),
                ("reachability", OptionalText),
                ("reachability_evidence", OptionalText),
                ("code_locations", Locations),
                ("fix_verification", OptionalText),
                ("contextual_cvss_breakdown", OptionalBreakdown),
                ("contextual_cvss_reasoning", OptionalText),
            ],
        },
        "list_reports" => Contract {
            timeout: 30,
            strict: true,
            documentation: include_str!("contracts/list_reports.md"),
            fields: &[
                ("severity", OptionalText),
                ("finding_class", OptionalText),
                ("target", OptionalText),
                ("search", OptionalText),
                ("include_details", Flag),
            ],
        },
        "get_report" => Contract {
            timeout: 30,
            strict: true,
            documentation: include_str!("contracts/get_report.md"),
            fields: &[("report_id", Text)],
        },
        "finish_scan" => Contract {
            timeout: 60,
            strict: true,
            documentation: include_str!("contracts/finish_scan.md"),
            fields: &[
                ("executive_summary", Text),
                ("methodology", Text),
                ("technical_analysis", Text),
                ("recommendations", Text),
            ],
        },

        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_owned())),
    })
}

#[pyfunction]
pub(super) fn report_tool<'p>(name: &str, dispatch: &Obj<'p>) -> PyResult<Obj<'p>> {
    use Field::*;
    let py = dispatch.py();
    let spec = contract(name)?;
    let required = py
        .import("inspect")?
        .getattr("Parameter")?
        .getattr("empty")?;
    let text = py.get_type::<PyString>().into_any();
    let list = py.get_type::<PyList>();
    let dict = py.get_type::<PyDict>();
    let typing = py.import("typing")?;
    let optional = typing.getattr("Optional")?;
    let fields = PyList::empty(py);
    for &(key, kind) in spec.fields {
        let mut hint = match kind {
            Text | OptionalText | Low => text.clone(),
            Flag => py.get_type::<pyo3::types::PyBool>().into_any(),
            Score => py.get_type::<pyo3::types::PyFloat>().into_any(),
            Breakdown | OptionalBreakdown => dict.get_item((&text, &text))?,
            Ids => list.get_item(&text)?,
            Locations => list.get_item(dict.get_item((&text, typing.getattr("Any")?))?)?,
        };
        let default = match kind {
            OptionalText | OptionalBreakdown | Ids | Locations => {
                hint = optional.get_item(hint)?;
                py.None().into_bound(py)
            }
            Flag => false.into_pyobject(py)?.to_owned().into_any(),
            Low => PyString::new(py, "low").into_any(),
            _ => required.clone(),
        };
        fields.append((key, hint, default))?;
    }
    let options = dict!(py,"timeout"=>spec.timeout,"strict"=>spec.strict);
    py.import("strix.tools._record_tool")?.call_method(
        "record_tool",
        (
            name,
            spec.documentation.trim_end().replace("\r\n", "\n"),
            fields,
            dispatch,
        ),
        Some(&options),
    )
}

#[test]
fn report_fields_are_unique_and_documented() {
    for name in [
        "create_vulnerability_report",
        "update_vulnerability_report",
        "delete_vulnerability_report",
        "create_dependency_report",
        "list_reports",
        "get_report",
        "finish_scan",
    ] {
        let spec = contract(name).unwrap();
        let mut seen = std::collections::HashSet::new();
        for (key, _) in spec.fields {
            assert!(seen.insert(*key));
            assert!(spec.documentation.contains(key), "{name} lacks {key}");
        }
    }
}

// Reads and edits run on a worker thread. The caller's identity has already
// been captured on the event loop and never comes from SDK argument fields.
#[pyfunction]
pub(super) fn saved_report<'p>(
    name: &str,
    data: &Dict<'p>,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
    warning: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = data.py();
    let id = || data.as_any().get_item("report_id")?.extract::<String>();
    let result = match name {
        "get_report" => reader::_do_get_report(py, Some(&id()?), agent_id),
        "list_reports" => reader::_do_list_reports(
            py,
            &field(data, "severity")?,
            &field(data, "finding_class")?,
            &field(data, "target")?,
            &field(data, "search")?,
            field(data, "include_details")?.is_truthy()?,
            agent_id,
        ),
        "delete_vulnerability_report" => {
            return edits::_do_delete(
                py,
                Some(&id()?),
                Some(&field(data, "delete_reason")?.extract::<String>()?),
                agent_id,
                agent_name,
            )
        }
        "update_vulnerability_report" => {
            let fields = records::revision_arguments(data)?;
            if let Some(message) = warning.filter(|s| !s.is_empty()) {
                if fields.values().iter().all(|v| v.is_none()) {
                    return Ok(dict!(py,"success"=>false,"error"=>message,"report_id"=>id()?));
                }
            }
            let reason = field(data, "update_reason")?.extract::<String>()?;
            let result =
                edits::_do_update(Some(&id()?), Some(&reason), &fields, agent_id, agent_name)?;
            return _with_warning(&result, warning);
        }
        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_owned())),
    };
    match result {
        Err(err)
            if err.is_instance_of::<pyo3::exceptions::PyImportError>(py)
                || err.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
        {
            let opts = dict!(py,"exc_info"=>err.value(py));
            edits::logger(py)?.call_method("exception", ("report reader failed",), Some(&opts))?;
            Ok(
                dict!(py,"success"=>false,"error"=>format!("Failed to read reports: {}",err.value(py).str()?)),
            )
        }
        other => other,
    }
}

#[test]
fn unverified_empty_revision_never_reaches_storage() -> PyResult<()> {
    Python::attach(|py| {
        let name = "update_vulnerability_report";
        let input = PyDict::new(py);
        for &(key, _) in contract(name)?.fields {
            input.set_item(key, py.None())?;
        }
        input.set_item("report_id", "demo")?;
        let result = saved_report(name, &input, None, None, Some("unverified"))?;
        assert!(field(&result, "error")?.eq("unverified")?);
        assert!(field(&result, "report_id")?.eq("demo")?);
        assert!(!field(&result, "success")?.is_truthy()?);
        Ok(())
    })
}
