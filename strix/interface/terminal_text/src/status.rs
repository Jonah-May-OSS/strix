//! Format supplied report snapshots. Cache one encoded statistics response,
//! never the mutable Rich object or the body of a finding.
use super::*;

fn payload<'a>(data: &Record<'a>) -> PyResult<Obj<'a>> {
    let py = data.py();
    let options = PyDict::new(py);
    options.set_item("default", py.get_type::<PyString>())?;
    py.import("json")?
        .call_method("dumps", (data,), Some(&options))?
        .call_method0("encode")
}

fn rich<'a>(response: &Obj<'a>) -> PyResult<Obj<'a>> {
    let py = response.py();
    let text = py.import("rich.text")?.call_method0("Text")?;
    for pair in py
        .import("json")?
        .call_method1("loads", (response,))?
        .try_iter()?
    {
        let pair = pair?;
        let style = pair.get_item(1)?;
        text.call_method1(
            "append",
            (pair.get_item(0)?, style.is_truthy()?.then_some(style)),
        )?;
    }
    Ok(text)
}

fn binary(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.report.writer")?
        .call_method0("reporter_path")
}

#[pyfunction]
fn format_vulnerability_report<'a>(report: &Obj<'a>) -> PyResult<Obj<'a>> {
    let py = report.py();
    let data = PyDict::new(py);
    data.set_item("kind", "finding")?;
    data.set_item("report", report)?;
    let args = PyList::empty(py);
    args.append(binary(py)?)?;
    args.append("format-terminal")?;
    rich(
        &py.import("strix.interface.viewer.native")?
            .call_method1("run_native", (args, payload(&data)?))?,
    )
}

fn settings(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.config")?
        .call_method0("load_settings")?
        .getattr("llm")
}

#[pyfunction]
fn is_subscription_run(report_state: &Obj<'_>) -> PyResult<bool> {
    let py = report_state.py();
    if report_state.hasattr("run_record")? {
        let record = report_state.getattr("run_record")?;
        if record.is_instance_of::<PyDict>() {
            let mode = record.call_method1("get", ("auth_mode",))?;
            if mode.is_truthy()? {
                return mode.eq("subscription");
            }
        }
    }
    py.import("strix.config.codex")?
        .call_method1("auth_mode", (settings(py)?.getattr("model")?,))?
        .eq("subscription")
}

fn counters<'a>(state: &Obj<'a>) -> PyResult<Record<'a>> {
    let py = state.py();
    let usage = if state.hasattr("get_total_llm_usage")? {
        state.call_method0("get_total_llm_usage")?
    } else if state.hasattr("run_record")? {
        state
            .getattr("run_record")?
            .call_method1("get", ("llm_usage",))?
    } else {
        py.None().into_bound(py)
    };
    let usage = usage
        .cast_into::<PyDict>()
        .unwrap_or_else(|_| PyDict::new(py));
    let out = PyDict::new(py);
    for field in ["requests", "input_tokens", "output_tokens", "cost"] {
        out.set_item(field, usage.get_item(field)?)?;
    }
    let mut details = usage.get_item("input_tokens_details")?;
    if let Some(list) = details.as_ref().and_then(|obj| obj.cast::<PyList>().ok()) {
        details = list.iter().next();
    }
    if let Some(record) = details.and_then(|v| v.cast_into::<PyDict>().ok()) {
        let selected = PyDict::new(py);
        selected.set_item("cached_tokens", record.get_item("cached_tokens")?)?;
        out.set_item("input_tokens_details", selected)?;
    }
    Ok(out)
}

#[pyfunction]
fn response<'a>(binary: &Obj<'a>, data: &Obj<'a>) -> PyResult<Obj<'a>> {
    data.py()
        .import("strix.interface.viewer.native")?
        .call_method1("terminal_stats", (binary, data))
}

fn stats<'a>(
    module: &Bound<'a, PyModule>,
    state: &Obj<'a>,
    live: bool,
    phase: Option<&str>,
) -> PyResult<Obj<'a>> {
    let py = state.py();
    if !state.is_truthy()? {
        return py.import("rich.text")?.call_method0("Text");
    }
    let data = PyDict::new(py);
    data.set_item("kind", if live { "live" } else { "final" })?;
    data.set_item("usage", counters(state)?)?;
    let severities = PyList::empty(py);
    for item in state.getattr("vulnerability_reports")?.try_iter()? {
        severities.append(item?.call_method1("get", ("severity",))?)?;
    }
    data.set_item("severities", severities)?;
    data.set_item("subscription", is_subscription_run(state)?)?;
    if live {
        let llm = settings(py)?;
        data.set_item("startup_phase", phase)?;
        let model = llm.getattr("model")?;
        if model.is_truthy()? {
            data.set_item("model", model)?;
        } else {
            data.set_item("model", "unknown")?;
        }
        let effort = llm.getattr("effort_models")?;
        let models = PyList::empty(py);
        if effort.is_truthy()? {
            models.call_method1("extend", (effort,))?;
        }
        data.set_item("effort_models", models)?;
    }
    rich(&module.call_method1("_stats_response", (binary(py)?, payload(&data)?))?)
}

#[pyfunction(pass_module)]
fn build_final_stats_text<'a>(
    module: &Bound<'a, PyModule>,
    report_state: &Obj<'a>,
) -> PyResult<Obj<'a>> {
    stats(module, report_state, false, None)
}

#[pyfunction(pass_module, signature=(report_state,*,startup_phase=None))]
fn build_live_stats_text<'a>(
    module: &Bound<'a, PyModule>,
    report_state: &Obj<'a>,
    startup_phase: Option<&str>,
) -> PyResult<Obj<'a>> {
    stats(module, report_state, true, startup_phase)
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let cache = m
        .py()
        .import("functools")?
        .call_method1("lru_cache", (1,))?;
    m.add(
        "_stats_response",
        cache.call1((wrap_pyfunction!(response, m)?,))?,
    )?;
    m.add_function(wrap_pyfunction!(format_vulnerability_report, m)?)?;
    m.add_function(wrap_pyfunction!(is_subscription_run, m)?)?;
    m.add_function(wrap_pyfunction!(build_final_stats_text, m)?)?;
    m.add_function(wrap_pyfunction!(build_live_stats_text, m)?)
}

#[test]
fn counters_only_send_display_fields() -> PyResult<()> {
    Python::attach(|py| {
        let state = py.import("types")?.call_method0("SimpleNamespace")?;
        let data=py.import("json")?.call_method1("loads",(r#"{"llm_usage":{"requests":1,"input_tokens_details":[{"cached_tokens":88,"metadata":"private"}],"ignored":"private"},"auth_mode":"subscription"}"#,))?;
        state.setattr("run_record", data)?;
        assert!(is_subscription_run(&state)?);
        let filtered = counters(&state)?;
        assert!(!filtered.repr()?.contains("private")?);
        assert!(filtered
            .as_any()
            .get_item("input_tokens_details")?
            .get_item("cached_tokens")?
            .eq(88)?);
        Ok(())
    })
}
