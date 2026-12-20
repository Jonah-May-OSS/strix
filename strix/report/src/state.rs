//! Per-run state visible to the host. Rust owns all transitions. Mutable
//! containers retain identity for existing UI and persistence callbacks.
use super::*;
use crate::writer::{finding_record, finish_withdrawal, format_document};
use pyo3::exceptions::PyException;

pyo3::create_exception!(state, ReportRollbackError, PyRuntimeError);

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<ReportState>()?;
    measurements::register(m)?;
    completion::register(m)?;
    m.add("ReportRollbackError", py.get_type::<ReportRollbackError>())?;
    m.add("_global_report_state", py.None())?;
    m.add("publish_run", module(py, "writer")?.getattr("publish_run")?)?;
    m.add(
        "streamed_openrouter_costs",
        module(py, "pricing")?.getattr("StreamReceipts")?.call0()?,
    )?;
    m.add_function(wrap_pyfunction!(get_global_report_state, m)?)?;
    m.add_function(wrap_pyfunction!(set_global_report_state, m)?)?;
    m.add_function(wrap_pyfunction!(record_llm_request, m)?)?;
    m.add_function(wrap_pyfunction!(record_tool_call, m)?)?;
    m.add_function(wrap_pyfunction!(record_openrouter_provider, m)?)?;
    m.add_function(wrap_pyfunction!(litellm_cost_callback, m)?)?;
    Ok(())
}

#[pyfunction]
fn get_global_report_state(py: Python<'_>) -> PyResult<Obj<'_>> {
    module(py, "state")?.getattr("_global_report_state")
}
#[pyfunction]
fn set_global_report_state(report_state: &Obj<'_>) -> PyResult<()> {
    let m = module(report_state.py(), "state")?;
    m.setattr("_global_report_state", report_state)?;
    m.getattr("streamed_openrouter_costs")?
        .call_method0("clear")?;
    Ok(())
}
pub fn active(py: Python<'_>) -> PyResult<Obj<'_>> {
    module(py, "state")?.call_method0("get_global_report_state")
}
fn settings(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.config.loader")?
        .call_method0("load_settings")?
        .getattr("llm")
}

#[pyclass(module = "strix.report.state", dict)]
struct ReportState;
type State<'p> = Bound<'p, ReportState>;
const HISTORY: &str = "deleted_vulnerability_reports";
fn record<'p>(s: &State<'p>) -> PyResult<Dict<'p>> {
    Ok(s.getattr("run_record")?.cast_into::<PyDict>()?)
}
fn reports<'p>(s: &State<'p>) -> PyResult<Bound<'p, PyList>> {
    Ok(s.getattr("vulnerability_reports")?.cast_into::<PyList>()?)
}
fn lookup<'p>(s: &State<'p>, id: &str) -> PyResult<Option<(usize, Dict<'p>)>> {
    for (idx, row) in reports(s)?.iter().enumerate() {
        if field(&row, "id")?.eq(id)? {
            return Ok(Some((idx, row.cast_into::<PyDict>()?)));
        }
    }
    Ok(None)
}
fn notify(s: &State<'_>, name: &str, value: &Obj<'_>) -> PyResult<()> {
    let callback = s.getattr(name)?;
    if callback.is_truthy()? {
        callback.call1((value,))?;
    }
    Ok(())
}
fn connections(s: &State<'_>, action: &str, key: &str, rows: &Obj<'_>) -> PyResult<()> {
    let data = record(s)?;
    let patch = format_document(
        "report-state",
        &dict!(s.py(),"action"=>action,"previous"=>field(&data,key)?,"rows"=>rows),
    )?;
    if !patch.is_empty() {
        data.call_method1("update", (patch,))?;
        s.call_method0("save_run_data")?;
    }
    Ok(())
}
fn write(s: &State<'_>) -> PyResult<()> {
    let py = s.py();
    let timer = s.getattr("_pending_usage_save")?;
    if !timer.is_none() {
        timer.get_item(1)?.call_method0("cancel")?;
        s.setattr("_pending_usage_save", py.None())?;
    }
    let start = now(py)?;
    let result = s.call_method0("_write_artifacts_now");
    s.setattr("_last_publication", (start, now(py)?))?;
    result.map(|_| ())
}
fn coverage<'p>(s: &State<'p>) -> PyResult<Dict<'p>> {
    let entries = s
        .py()
        .import("strix.tools.coverage.tools")?
        .call_method0("get_coverage_entries")?;
    coverage::coverage_snapshot(&entries, Some(&s.getattr("scan_ended_exit_reason")?))
}
#[pymethods]
impl ReportState {
    #[new]
    #[pyo3(signature=(run_name=None))]
    fn new(py: Python<'_>, run_name: Option<&str>) -> PyResult<Py<Self>> {
        let s = Bound::new(py, Self)?;
        let auth = py
            .import("strix.config.codex")?
            .call_method1("auth_mode", (settings(py)?.getattr("model")?,))?;
        let data = format_document(
            "initial-record",
            &dict!(py, "run_name" => run_name, "auth_mode" => &auth),
        )?;
        let ledger = module(py, "usage")?.getattr("LLMUsageLedger")?.call0()?;
        ledger.setattr("zero_cost", auth.eq("subscription")?)?;
        s.setattr("_llm_usage", ledger)?;
        s.setattr("run_name", run_name)?;
        for key in ["run_id", "start_time"] {
            s.setattr(key, field(&data, key)?)?;
        }
        s.setattr("run_record", data)?;
        s.setattr("vulnerability_reports", PyList::empty(py))?;
        for key in [
            "end_time",
            "final_scan_result",
            "scan_config",
            "_run_dir",
            "_last_publication",
            "_pending_usage_save",
            "caido_url",
            "vulnerability_found_callback",
            "vulnerability_updated_callback",
            "vulnerability_deleted_callback",
            "scan_ended_exit_reason",
        ] {
            s.setattr(key, py.None())?;
        }
        for key in [
            "_llm_usage_record_stale",
            "posthog_scan_ended_sent",
            "scarf_scan_ended_sent",
        ] {
            s.setattr(key, false)?;
        }
        Ok(s.unbind())
    }
    fn get_run_dir<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        let mut dir = slf.getattr("_run_dir")?;
        if dir.is_none() {
            let py = slf.py();
            dir = py
                .import("strix.core.paths")?
                .call_method1("run_dir_for", (slf.getattr("run_id")?,))?;
            dir.call_method(
                "mkdir",
                (),
                Some(&dict!(py, "parents" => true, "exist_ok" => true)),
            )?;
            slf.setattr("_run_dir", &dir)?;
        }
        Ok(dir)
    }
    fn hydrate_from_run_dir(slf: &State<'_>) -> PyResult<()> {
        let saved = slf
            .getattr("_llm_usage")?
            .call_method1("restore_report", (slf.call_method0("get_run_dir")?,))?;
        let data = saved.get_item("record")?;
        if data.is_truthy()? {
            record(slf)?.call_method1("update", (data,))?;
            slf.setattr("_llm_usage_record_stale", false)?;
        }
        for (key, attr) in [
            ("start_time", "start_time"),
            ("end_time", "end_time"),
            ("markdown", "final_scan_result"),
            ("findings", "vulnerability_reports"),
        ] {
            if let Some(value) = saved.cast::<PyDict>()?.get_item(key)? {
                slf.setattr(attr, value)?;
            }
        }
        Ok(())
    }
    #[pyo3(signature=(title,severity,*args,**kwargs))]
    fn add_vulnerability_report<'p>(
        slf: &State<'p>,
        title: &str,
        severity: &str,
        args: &Bound<'p, PyTuple>,
        kwargs: Option<&Dict<'p>>,
    ) -> PyResult<String> {
        const FIELDS: &[&str] = &[
            "description",
            "impact",
            "target",
            "technical_analysis",
            "poc_description",
            "poc_script_code",
            "remediation_steps",
            "evidence",
            "assumptions",
            "counterevidence",
            "confidence",
            "confidence_rationale",
            "severity_change_conditions",
            "fix_effort",
            "cvss",
            "cvss_breakdown",
            "endpoint",
            "method",
            "cve",
            "cwe",
            "code_locations",
            "http_exchange_ids",
            "fix_verification",
            "fix_pr_body",
            "finding_class",
            "dependency_metadata",
            "agent_id",
            "agent_name",
        ];
        let py = slf.py();
        let rows = reports(slf)?;
        let ids = PyList::empty(py);
        for row in &rows {
            ids.append(field(&row, "id")?)?;
        }
        let payload = dict!(py,
            "title" => title,
            "severity" => severity,
            "history" => field(&record(slf)?.into_any(),HISTORY)?,
            "active_ids" => ids,
        );
        if args.len() > FIELDS.len() {
            return Err(PyTypeError::new_err("Too many report arguments"));
        }
        if let Some(kw) = kwargs {
            for (key, _) in kw {
                if !FIELDS[args.len()..].contains(&key.extract::<String>()?.as_str()) {
                    return Err(PyTypeError::new_err(format!(
                        "Unknown or repeated report field: {key}"
                    )));
                }
            }
        }
        for (index, &key) in FIELDS.iter().enumerate() {
            if index < args.len() {
                payload.set_item(key, args.get_item(index)?)?;
            } else {
                payload.set_item(
                    key,
                    kwargs.map(|kw| kw.get_item(key)).transpose()?.flatten(),
                )?;
            }
        }
        let item = finding_record("create", &payload)?;
        let id = string(&field(&item, "id")?);
        if id.is_empty() {
            return Err(PyOSError::new_err("Missing report ID from native writer"));
        }
        notify(slf, "vulnerability_found_callback", &item)?;
        rows.append(&item)?;
        let info = dict!(py, "cwe" => field(&payload, "cwe")?, "is_cve" => field(&payload, "cve")?.is_truthy()?);
        for provider in ["posthog", "scarf"] {
            py.import("strix.telemetry")?
                .getattr(provider)?
                .call_method("finding", (severity,), Some(&info))?;
        }
        slf.call_method0("save_run_data")?;
        Ok(id)
    }
    #[pyo3(signature=(report_id,fields,*,update_reason=None,updated_by_agent_id=None,updated_by_agent_name=None))]
    fn update_vulnerability_report<'p>(
        slf: &State<'p>,
        report_id: &str,
        fields: &Dict<'p>,
        update_reason: Option<&str>,
        updated_by_agent_id: Option<&str>,
        updated_by_agent_name: Option<&str>,
    ) -> PyResult<Option<Dict<'p>>> {
        let Some((_, report)) = lookup(slf, report_id)? else {
            return Ok(None);
        };
        let revised = finding_record(
            "revise",
            &dict!(slf.py(),"report"=>&report,"fields"=>fields,"reason"=>update_reason,"agent_id"=>updated_by_agent_id,"agent_name"=>updated_by_agent_name),
        )?;
        if revised.is_none() {
            return Ok(None);
        }
        notify(slf, "vulnerability_updated_callback", &revised)?;
        report.clear();
        report.call_method1("update", (revised,))?;
        slf.call_method0("save_run_data")?;
        Ok(Some(report))
    }
    #[pyo3(signature=(report_id,*,delete_reason,deleted_by_agent_id=None,deleted_by_agent_name=None))]
    fn delete_vulnerability_report<'p>(
        slf: &State<'p>,
        report_id: &str,
        delete_reason: &str,
        deleted_by_agent_id: Option<&str>,
        deleted_by_agent_name: Option<&str>,
    ) -> PyResult<Option<Dict<'p>>> {
        let py = slf.py();
        let Some((index, report)) = lookup(slf, report_id)? else {
            return Ok(None);
        };
        let record = record(slf)?;
        let rows = reports(slf)?;
        let history = record.get_item(HISTORY)?;
        let summary = PyDict::new(py);
        for key in ["id", "title", "severity", "timestamp", "agent_id"] {
            summary.set_item(key, field(&report, key)?)?;
        }
        let change = finding_record(
            "deletion",
            &dict!(py, "report" => summary, "history" => &history, "reason" => delete_reason, "agent_id" => deleted_by_agent_id, "agent_name" => deleted_by_agent_name),
        )?;
        let entry = change.get_item("entry")?;
        let updated = PyList::empty(py);
        if let Some(previous) = &history {
            for pos in change.get_item("keep")?.try_iter()? {
                updated.append(previous.get_item(pos?)?)?;
            }
        }
        updated.append(&entry)?;
        rows.del_item(index)?;
        record.set_item(HISTORY, updated)?;
        // Save first. A rejected persistence callback must restore both the
        // exact in-memory objects and their previous on-disk representation.
        let commit = || -> PyResult<()> {
            slf.call_method0("_write_artifacts")?;
            let event = report.copy()?;
            event.set_item("deletion", entry.call_method0("copy")?)?;
            notify(slf, "vulnerability_deleted_callback", &event)
        };
        if let Err(cause) = commit() {
            rows.insert(index, &report)?;
            if let Some(previous) = history {
                record.set_item(HISTORY, previous)?;
            } else {
                record.del_item(HISTORY)?;
            }
            if let Err(rollback) = slf.call_method0("_write_artifacts") {
                let err = ReportRollbackError::new_err(format!(
                    "Deletion of report '{report_id}' failed ({cause}) and the on-disk indexes \
                     could not be restored; the report is still on file and the indexes are \
                     rewritten on the next save"
                ));
                err.value(py).setattr("report_id", report_id)?;
                err.value(py).setattr("cause", cause.value(py))?;
                err.set_cause(py, Some(rollback));
                return Err(err);
            }
            return Err(cause);
        }
        let run_dir = slf.call_method0("get_run_dir")?;
        let timestamp: String = entry.get_item("deleted_at")?.extract()?;
        if let Err(e) = finish_withdrawal(&run_dir, report_id, &timestamp) {
            log(
                py,
                "error",
                &format!("could not remove withdrawn report Markdown for {report_id}: {e}"),
            );
        }
        Ok(Some(report))
    }
    fn get_existing_vulnerabilities<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        reports(slf)?.call_method0("copy")
    }
    #[pyo3(signature=(*,agent_id,usage,agent_name=None,model=None))]
    fn record_sdk_usage(
        slf: &State<'_>,
        agent_id: &str,
        usage: &Obj<'_>,
        agent_name: Option<&str>,
        model: Option<&str>,
    ) -> PyResult<()> {
        let py = slf.py();
        let timer = slf.getattr("_pending_usage_save")?;
        let pending = !timer.is_none()
            && !timer.get_item(0)?.call_method0("is_closed")?.is_truthy()?
            && !timer.get_item(1)?.call_method0("cancelled")?.is_truthy()?;
        let stamp = if pending { None } else { Some(now(py)?) };
        let args = dict!(py,
            "agent_id" => agent_id,
            "usage" => usage,
            "agent_name" => agent_name,
            "model" => model,
            "publication" => slf.getattr("_last_publication")?,
            "now_ns" => stamp,
        );
        let update = slf
            .getattr("_llm_usage")?
            .call_method("record", (), Some(&args))?;
        if update.is_none() {
            return Ok(());
        }
        slf.setattr("_llm_usage_record_stale", true)?;
        if let Some(delay) = update.get_item(0)?.extract::<Option<f64>>()? {
            if delay == 0.0 {
                slf.call_method0("save_run_data")?;
            } else {
                match py.import("asyncio")?.call_method0("get_running_loop") {
                    Ok(event_loop) => {
                        let handle = event_loop
                            .call_method1("call_later", (delay, slf.getattr("save_run_data")?))?;
                        slf.setattr("_pending_usage_save", (event_loop, handle))?;
                    }
                    Err(e) if e.is_instance_of::<PyRuntimeError>(py) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
    fn record_observed_llm_cost(slf: &State<'_>, cost: f64) -> PyResult<()> {
        slf.getattr("_llm_usage")?
            .call_method1("record_observed_cost", (cost,))?;
        slf.setattr("_llm_usage_record_stale", true)
    }
    fn get_process_accounting<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        slf.getattr("_llm_usage")?.call_method0("process_totals")
    }
    fn get_process_llm_providers<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        slf.call_method0("get_process_accounting")?
            .get_item("providers")
    }
    fn get_process_llm_usage<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        slf.call_method0("get_process_accounting")?
            .get_item("usage")
    }
    fn get_total_llm_usage<'p>(slf: &State<'p>) -> PyResult<Obj<'p>> {
        let data = record(slf)?;
        if slf.getattr("_llm_usage_record_stale")?.is_truthy()?
            || !field(&data, "llm_usage")?.is_truthy()?
        {
            data.set_item(
                "llm_usage",
                slf.getattr("_llm_usage")?.call_method0("to_record")?,
            )?;
            slf.setattr("_llm_usage_record_stale", false)?;
        }
        field(&data, "llm_usage")?.call_method0("copy")
    }
    fn get_total_llm_cost(slf: &State<'_>) -> PyResult<f64> {
        slf.getattr("_llm_usage")?.getattr("total_cost")?.extract()
    }
    fn update_scan_final_fields(
        slf: &State<'_>,
        executive_summary: &str,
        methodology: &str,
        technical_analysis: &str,
        recommendations: &str,
    ) -> PyResult<()> {
        let py = slf.py();
        let sections = [
            executive_summary,
            methodology,
            technical_analysis,
            recommendations,
        ];
        let doc = format_document(
            "report-state",
            &dict!(py, "action" => "finalize", "sections" => sections),
        )?;
        slf.setattr("final_scan_result", field(&doc, "markdown")?)?;
        let data = record(slf)?;
        data.call_method1("update", (field(&doc, "record")?,))?;
        slf.setattr("end_time", field(&data, "end_time")?)?;
        slf.call_method0("save_run_data")?;
        for name in ["posthog", "scarf"] {
            py.import("strix.telemetry")?.getattr(name)?.call_method(
                "end",
                (slf,),
                Some(&dict!(py, "exit_reason" => "finished_by_tool")),
            )?;
        }
        Ok(())
    }
    fn record_mcp_connections(slf: &State<'_>, names: &Obj<'_>) -> PyResult<()> {
        connections(slf, "connection_names", "mcp_connections", names)
    }
    fn record_mcp_connection_status(slf: &State<'_>, status: &Obj<'_>) -> PyResult<()> {
        let rows = PyList::empty(slf.py());
        for item in status.try_iter()? {
            let row = item?.cast_into::<PyDict>()?;
            let public = PyDict::new(slf.py());
            for key in ["name", "provider", "tool_count", "dead"] {
                if let Some(v) = row.get_item(key)? {
                    public.set_item(key, v)?;
                }
            }
            rows.append(public)?;
        }
        connections(slf, "connection_status", "mcp_connection_status", &rows)
    }
    fn set_scan_config(slf: &State<'_>, config: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let plan = format_document("report-state", &dict!(py, "action" => "begin"))?;
        let projected = PyDict::new(py);
        for (key, pair) in field(&plan, "fields")?.cast::<PyDict>()? {
            let mut value = config.call_method1("get", (pair.get_item(0)?, pair.get_item(1)?))?;
            match string(&key).as_str() {
                "non_interactive" => projected.set_item(key, value.is_truthy()?)?,
                "skills" => {
                    if !value.is_truthy()? {
                        value = PyList::empty(py).into_any();
                    }
                    projected.set_item(key, py.get_type::<PyList>().call1((value,))?)?;
                }
                _ => projected.set_item(key, value)?,
            }
        }
        let data = record(slf)?;
        slf.setattr("scan_config", config)?;
        for key in field(&plan, "remove")?.try_iter()? {
            data.call_method1("pop", (key?, py.None()))?;
        }
        data.call_method1("update", (field(&plan, "set")?,))?;
        data.call_method1("update", (projected,))?;
        slf.setattr("end_time", py.None())?;
        slf.setattr("final_scan_result", py.None())
    }
    #[pyo3(signature=(mark_complete=false,status=None))]
    fn save_run_data(slf: &State<'_>, mark_complete: bool, status: Option<&str>) -> PyResult<()> {
        let py = slf.py();
        if mark_complete || status.is_some_and(|v| !v.is_empty()) {
            let data = record(slf)?;
            let patch = format_document(
                "report-state",
                &dict!(py, "action" => "close", "current" => field(&data, "status")?, "complete" => mark_complete, "status" => status, "end_time" => slf.getattr("end_time")?),
            )?;
            if !patch.is_empty() {
                slf.setattr("end_time", field(&patch, "end_time")?)?;
                data.call_method1("update", (patch,))?;
            }
        }
        if let Err(e) = slf.call_method0("_write_artifacts") {
            if !e.is_instance_of::<PyOSError>(py) && !e.is_instance_of::<PyRuntimeError>(py) {
                return Err(e);
            }
            log(py, "error", &format!("Failed to save scan data: {e}"));
        }
        Ok(())
    }
    #[pyo3(signature=(status="stopped"))]
    fn cleanup(slf: &State<'_>, status: &str) -> PyResult<()> {
        slf.call_method("save_run_data", (), Some(&dict!(slf.py(),"status"=>status)))?;
        Ok(())
    }
    fn _coverage_snapshot<'p>(slf: &State<'p>) -> PyResult<Option<Dict<'p>>> {
        match coverage(slf) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.is_instance_of::<PyException>(slf.py()) => {
                log(
                    slf.py(),
                    "warning",
                    &format!("coverage document build failed (non-fatal): {e}"),
                );
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
    fn _write_artifacts(slf: &State<'_>) -> PyResult<()> {
        write(slf)
    }
    fn _write_artifacts_now(slf: &State<'_>) -> PyResult<()> {
        let py = slf.py();
        let dir = slf.call_method0("get_run_dir")?;
        let version = py
            .import("importlib.metadata")?
            .call_method1("version", ("strix-agent",))
            .ok();
        let options = dict!(py,
            "coverage" => slf.call_method0("_coverage_snapshot")?,
            "tool_version" => version,
            "ledger" => slf.getattr("_llm_usage")?,
        );
        let warnings = module(py, "state")?.call_method(
            "publish_run",
            (dir, record(slf)?, reports(slf)?),
            Some(&options),
        )?;
        slf.setattr("_llm_usage_record_stale", false)?;
        for warning in warnings.try_iter()? {
            log(
                py,
                "warning",
                &format!("{} publication failed (non-fatal)", warning?),
            );
        }
        Ok(())
    }
}
fn timing(state: &Obj<'_>, data: &Dict<'_>) -> PyResult<()> {
    let py = state.py();
    match format_document("timing", data) {
        Ok(patch) => {
            let record = state.getattr("run_record")?;
            for (key, row) in patch.iter() {
                record
                    .call_method1("setdefault", (key, PyList::empty(py)))?
                    .call_method1("append", (row,))?;
            }
        }
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            log(py, "warning", "Failed to record report timing")
        }
        Err(e) => return Err(e),
    }
    Ok(())
}
#[pyfunction]
fn record_llm_request(event: &Obj<'_>) -> PyResult<()> {
    let py = event.py();
    let state = active(py)?;
    if state.is_none() {
        return Ok(());
    }
    let fields = PyList::empty(py);
    fields.append(event.getattr("started_at")?.call_method0("isoformat")?)?;
    for k in ["agent_id", "model", "provider"] {
        fields.append(event.getattr(k)?)?;
    }
    fields.append(field(&event.getattr("details")?, "upstream_provider")?)?;
    for k in [
        "outcome",
        "status_code",
        "duration_ms",
        "time_to_first_token_ms",
        "input_tokens",
        "cached_input_tokens",
        "output_tokens",
        "retry_attempt",
    ] {
        fields.append(event.getattr(k)?)?;
    }
    timing(&state, &dict!(py, "request" => fields))
}
#[pyfunction(signature=(*,started_at,agent_id,tool,duration_ms))]
fn record_tool_call(
    started_at: &Obj<'_>,
    agent_id: Option<&str>,
    tool: &str,
    duration_ms: i64,
) -> PyResult<()> {
    let py = started_at.py();
    let state = active(py)?;
    if state.is_none() {
        return Ok(());
    }
    let row = (
        started_at.call_method0("isoformat")?,
        agent_id,
        tool,
        duration_ms,
    );
    timing(&state, &dict!(py, "tool" => row))
}
#[pyfunction(signature=(provider,usage,response_id=None))]
fn record_openrouter_provider(
    provider: &Obj<'_>,
    usage: &Obj<'_>,
    response_id: Option<&Obj<'_>>,
) -> PyResult<()> {
    if !usage.is_instance_of::<PyDict>() {
        return Ok(());
    }
    let py = usage.py();
    let receipts = module(py, "state")?.getattr("streamed_openrouter_costs")?;
    let state = active(py)?;
    if state.is_none() {
        receipts.call_method1("remember", (response_id, usage, provider))?;
        return Ok(());
    }
    let ledger = state.getattr("_llm_usage")?;
    let context = py
        .import("strix.llm.request_log")?
        .call_method0("current_call_context")?;
    let options = dict!(py,
        "agent_id" => context.getattr("agent_id")?,
        "block" => settings(py)?.getattr("cache_block_tokens")?,
        "subscription" => ledger.getattr("zero_cost")?,
    );
    let event = receipts.call_method("remember", (response_id, usage, provider), Some(&options))?;
    ledger.call_method1("record_provider", (event,))?;
    state.setattr("_llm_usage_record_stale", true)
}
#[pyfunction(signature=(kwargs,completion_response,_start_time=None,_end_time=None))]
fn litellm_cost_callback(
    kwargs: &Obj<'_>,
    completion_response: &Obj<'_>,
    _start_time: Option<&Obj<'_>>,
    _end_time: Option<&Obj<'_>>,
) -> PyResult<()> {
    let py = kwargs.py();
    let cost = module(py, "state")?
        .getattr("streamed_openrouter_costs")?
        .call_method1("settle", (kwargs, completion_response))?;
    let state = active(py)?;
    if !cost.is_none() && !state.is_none() {
        if let Err(e) = state.call_method1("record_observed_llm_cost", (cost,)) {
            log(
                py,
                "error",
                &format!("Failed to record observed LiteLLM cost: {e}"),
            );
        }
    }
    Ok(())
}
