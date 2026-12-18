use super::*;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_function(wrap_pyfunction!(executable, m)?)?;
    m.add_function(wrap_pyfunction!(run_native, m)?)?;
    let common = part(py, "_common")?;
    for name in [
        "SESSION_ID",
        "base_props",
        "exception_props",
        "get_scan_phase",
        "is_first_run",
    ] {
        m.add(name, common.getattr(name)?)?;
    }
    m.add_function(wrap_pyfunction!(_enabled, m)?)?;
    m.add_function(wrap_pyfunction!(analytics_context, m)?)?;
    m.add_class::<Analytics>()?;
    m.add_class::<ViewerAnalytics>()?;
    m.add(
        "posthog",
        m.getattr("ViewerAnalytics")?.call1(("posthog",))?,
    )?;
    m.add("scarf", m.getattr("Analytics")?.call1(("scarf",))?)
}

#[pyfunction]
fn _enabled(py: Python<'_>) -> PyResult<bool> {
    let flag = env(py, "STRIX_TELEMETRY", "1")?;
    if !matches!(
        flag.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "on" | "yes" | "y" | "t"
    ) {
        return Ok(false);
    }
    py.import("strix.config")?
        .call_method0("load_settings")?
        .getattr("telemetry")?
        .getattr("enabled")?
        .extract()
}

fn context<'p>(events: &Bound<'p, PyModule>) -> PyResult<Option<Dict<'p>>> {
    let py = events.py();
    let mode = env(py, "STRIX_REQUIRE_PQC", "0")?;
    if !matches!(mode.as_str(), "0" | "1") || !events.call_method0("_enabled")?.is_truthy()? {
        return Ok(None);
    }
    // The isolated worker cannot honor a host proxy or custom trust store.
    for key in [
        "HTTPS_PROXY",
        "ALL_PROXY",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ] {
        if !env(py, key, "")?.is_empty() || !env(py, &key.to_ascii_lowercase(), "")?.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(fields!(py,
        "enabled" => true,
        "strict" => mode=="1",
        "session" => events.getattr("SESSION_ID")?,
        "properties" => events.call_method0("base_props")?,
    )))
}

#[pyfunction(pass_module)]
fn analytics_context<'p>(events: &Bound<'p, PyModule>) -> Option<Dict<'p>> {
    context(events).ok().flatten()
}

#[pyclass(module = "strix.telemetry.events", dict, subclass)]
struct Analytics {
    #[pyo3(get, set)]
    destination: String,
}

fn submit(destination: &str, event: &str, properties: &Dict<'_>) -> PyResult<bool> {
    let py = properties.py();
    let events = part(py, "events")?;
    let data = events.call_method0("analytics_context")?;
    if data.is_none() {
        return Ok(false);
    }
    let binary = events.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Ok(false);
    }
    let props = data.get_item("properties")?;
    props.call_method1("update", (properties,))?;
    if event == "scan_started" {
        props.set_item("first_run", events.call_method0("is_first_run")?)?;
    }
    data.set_item("destination", destination)?;
    data.set_item("event", event)?;
    let text: String = py
        .import("json")?
        .call_method("dumps", (data,), Some(&fields!(py, "allow_nan" => false)))?
        .extract()?;
    let cmd = [binary.str()?.to_string(), "analytics-submit".to_owned()];
    let reply = events.call_method(
        "run_native",
        (cmd, PyBytes::new(py, text.as_bytes())),
        Some(&fields!(py, "timeout" => 6)),
    )?;
    reply.call_method0("strip")?.eq(PyBytes::new(py, b"true"))
}

fn deliver(slf: &Obj<'_>, name: &str, props: &Dict<'_>) -> PyResult<bool> {
    slf.call_method1("_send", (name, props))?.is_truthy()
}

fn summary(slf: &Obj<'_>, state: &Obj<'_>) -> PyResult<bool> {
    let py = slf.py();
    if !part(py, "events")?.call_method0("_enabled")?.is_truthy()? {
        return Ok(false);
    }
    let accounting = state.call_method0("get_process_accounting")?;
    let levels = PyList::empty(py);
    for row in state.getattr("vulnerability_reports")?.try_iter()? {
        levels.append(row?.call_method1("get", ("severity", "info"))?)?;
    }
    let mut auth = state
        .getattr("run_record")?
        .call_method1("get", ("auth_mode",))?;
    if !auth.is_truthy()? {
        auth = "api_key".into_pyobject(py)?.into_any();
    }
    let props = fields!(py,
        "auth_mode" => auth,
        "exit_reason" => state.getattr("scan_ended_exit_reason")?,
        "duration_seconds" => accounting.get_item("duration_seconds")?,
        "severities" => levels,
        "usage" => accounting.get_item("usage")?,
        "providers" => accounting.get_item("providers")?,
        "skills" => py.import("strix.skills")?.call_method0("get_loaded_skill_names")?,
    );
    deliver(slf, "scan_ended", &props)
}

#[pymethods]
impl Analytics {
    #[new]
    fn new(destination: String) -> Self {
        Self { destination }
    }

    fn _send(&self, event: &str, properties: &Dict<'_>) -> bool {
        submit(&self.destination, event, properties).unwrap_or(false)
    }

    #[pyo3(signature=(model,scan_mode,is_whitebox,interactive,has_instructions,auth_mode=None))]
    fn start(
        slf: &Bound<'_, Self>,
        model: Option<&str>,
        scan_mode: Option<&str>,
        is_whitebox: bool,
        interactive: bool,
        has_instructions: bool,
        auth_mode: Option<&str>,
    ) -> PyResult<()> {
        let props = fields!(slf.py(),
            "model" => model,
            "auth_mode" => auth_mode.filter(|v|!v.is_empty()).unwrap_or("api_key"),
            "scan_mode" => scan_mode.filter(|v|!v.is_empty()).unwrap_or("unknown"),
            "is_whitebox" => is_whitebox,
            "interactive" => interactive,
            "has_instructions" => has_instructions,
        );
        deliver(slf, "scan_started", &props)?;
        Ok(())
    }

    #[pyo3(signature=(severity,cwe=None,is_cve=false))]
    fn finding(
        slf: &Bound<'_, Self>,
        severity: &str,
        cwe: Option<&str>,
        is_cve: bool,
    ) -> PyResult<()> {
        let props = fields!(slf.py(), "severity" => severity, "cwe" => cwe, "is_cve" => is_cve);
        deliver(slf, "finding_reported", &props)?;
        Ok(())
    }

    #[pyo3(signature=(report_state,exit_reason="completed"))]
    fn end(slf: &Bound<'_, Self>, report_state: &Obj<'_>, exit_reason: &str) -> PyResult<()> {
        let flag = format!("{}_scan_ended_sent", slf.borrow().destination);
        if report_state.getattr(&flag)?.is_truthy()? {
            return Ok(());
        }
        if report_state.getattr("scan_ended_exit_reason")?.is_none() {
            report_state.setattr("scan_ended_exit_reason", exit_reason)?;
        }
        if summary(slf, report_state).unwrap_or(false) {
            report_state.setattr(flag, true)?;
        }
        Ok(())
    }

    #[pyo3(signature=(error_type,exc=None))]
    fn error(slf: &Bound<'_, Self>, error_type: &str, exc: Option<&Obj<'_>>) -> PyResult<()> {
        let py = slf.py();
        let events = part(py, "events")?;
        let props = fields!(py, "error_type" => error_type, "phase" => events.call_method0("get_scan_phase")?);
        if let Some(e) = exc {
            props.call_method1("update", (events.call_method1("exception_props", (e,))?,))?;
        }
        deliver(slf, "error", &props)?;
        Ok(())
    }
}

#[pyclass(module="strix.telemetry.events",extends=Analytics)]
struct ViewerAnalytics;

#[pymethods]
impl ViewerAnalytics {
    #[new]
    fn new(destination: String) -> (Self, Analytics) {
        (Self, Analytics::new(destination))
    }
    fn viewer_opened(slf: &Bound<'_, Self>, source: &str, live: bool) -> PyResult<()> {
        deliver(
            slf,
            "viewer_opened",
            &fields!(slf.py(), "source" => source, "live" => live),
        )?;
        Ok(())
    }
    fn viewer_interaction(slf: &Bound<'_, Self>, plan: &Obj<'_>, body: &Dict<'_>) -> PyResult<()> {
        let approved = PyDict::new(slf.py());
        for (key, choices) in plan.get_item("fields")?.cast::<PyDict>()?.iter() {
            if let Some(value) = body.get_item(&key)? {
                if let Ok(text) = value.extract::<String>() {
                    if choices.contains(text.trim())? {
                        approved.set_item(key, text.trim())?;
                    }
                }
            }
        }
        deliver(slf, &plan.get_item("wire")?.extract::<String>()?, &approved)?;
        Ok(())
    }
    fn viewer_feedback_submitted(slf: &Bound<'_, Self>) -> PyResult<()> {
        deliver(slf, "viewer_feedback_submitted", &PyDict::new(slf.py()))?;
        Ok(())
    }
}

// Resolve the transport only for enabled events. Importing logging must work
// during early startup, even when the process has no home directory.
#[pyfunction]
fn executable<'p>(py: Python<'p>, name: &str, setting: &str) -> PyResult<Obj<'p>> {
    py.import("strix.interface.viewer.native")?
        .call_method1("executable", (name, setting))
}

#[pyfunction(signature=(command,payload,*,timeout))]
fn run_native<'p>(command: &Obj<'p>, payload: &Obj<'p>, timeout: u64) -> PyResult<Obj<'p>> {
    let py = command.py();
    py.import("strix.interface.viewer.native")?.call_method(
        "run_native",
        (command, payload),
        Some(&fields!(py, "timeout" => timeout)),
    )
}
