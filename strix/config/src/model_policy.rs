//! Keep provider quota pauses and request accounting consistent across SDK routes.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

type Obj<'p> = Bound<'p, PyAny>;
fn models(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.config.models")
}

#[pyfunction]
fn provider_quota_pause<'p>(error: &Obj<'p>) -> PyResult<Obj<'p>> {
    let m = models(error.py())?;
    if m.call_method0("load_settings")?
        .getattr("llm")?
        .getattr("pause_on_provider_quota")?
        .is_truthy()?
    {
        return m.call_method1("classify_provider_failure", (error,));
    }
    Ok(error.py().None().into_bound(error.py()))
}

fn paused(context: &Obj<'_>) -> PyResult<bool> {
    Ok(!models(context.py())?
        .call_method1("provider_quota_pause", (context.getattr("error")?,))?
        .is_none())
}

#[pyclass(frozen, module = "strix.config")]
struct QuotaPolicy(Py<PyAny>);

#[pymethods]
impl QuotaPolicy {
    fn __call__<'p>(&self, context: &Obj<'p>) -> PyResult<Obj<'p>> {
        if paused(context)? {
            return Ok(false.into_pyobject(context.py())?.to_owned().into_any());
        }
        self.0.bind(context.py()).call1((context,))
    }
}

#[pyfunction]
fn unless_out_of_quota(policy: Py<PyAny>) -> QuotaPolicy {
    QuotaPolicy(policy)
}

#[pyfunction]
fn retry_statusless_provider_errors(context: &Obj<'_>) -> PyResult<bool> {
    let normalized = context.getattr("normalized")?;
    if normalized.getattr("is_abort")?.is_truthy()? || paused(context)? {
        return Ok(false);
    }
    let refused = models(context.py())?
        .getattr("codex")?
        .call_method1("is_content_guardrail_error", (context.getattr("error")?,))?;
    Ok(!refused.is_truthy()? && normalized.getattr("status_code")?.is_none())
}

#[pyfunction]
fn default_model_retry(py: Python<'_>) -> PyResult<Obj<'_>> {
    let sdk = py.import("agents.retry")?;
    let policies = sdk.getattr("retry_policies")?;
    let config = py.import("strix.config")?;
    let policy = policies.call_method1(
        "any",
        (
            policies.call_method0("provider_suggested")?,
            policies.call_method0("network_error")?,
            policies.call_method1("http_status", ((429, 500, 502, 503, 504),))?,
            config.getattr("retry_statusless_provider_errors")?,
        ),
    )?;
    let backoff = PyDict::new(py);
    backoff.set_item("initial_delay", 2.0)?;
    backoff.set_item("max_delay", 90.0)?;
    backoff.set_item("multiplier", 2.0)?;
    backoff.set_item("jitter", false)?;
    let opts = PyDict::new(py);
    opts.set_item("max_retries", 5)?;
    opts.set_item(
        "backoff",
        sdk.call_method("ModelRetryBackoffSettings", (), Some(&backoff))?,
    )?;
    opts.set_item(
        "policy",
        config.call_method1("unless_out_of_quota", (policy,))?,
    )?;
    sdk.call_method("ModelRetrySettings", (), Some(&opts))
}

fn supported_effort(effort: Option<&str>) -> Option<&str> {
    match effort? {
        "" | "none" => None,
        "minimal" => Some("low"),
        "xhigh" | "max" => Some("high"),
        other => Some(other),
    }
}

#[pyfunction]
fn subscription_settings<'p>(settings: &Obj<'p>, effort: Option<&str>) -> PyResult<Obj<'p>> {
    let py = settings.py();
    let options = PyDict::new(py);
    options.set_item("store", false)?;
    options.set_item(
        "response_include",
        PyList::new(py, ["reasoning.encrypted_content"])?,
    )?;
    if let Some(effort) = supported_effort(effort) {
        let args = PyDict::new(py);
        args.set_item("effort", effort)?;
        options.set_item(
            "reasoning",
            py.import("openai.types.shared")?
                .call_method("Reasoning", (), Some(&args))?,
        )?;
    }
    let overrides = models(py)?.call_method("ModelSettings", (), Some(&options))?;
    settings.call_method1("resolve", (overrides,))
}

#[pyfunction]
fn routes_via_litellm(model: &Obj<'_>) -> PyResult<bool> {
    model.is_instance(
        &model
            .py()
            .import("agents.extensions.models.litellm_model")?
            .getattr("LitellmModel")?,
    )
}

#[pyfunction(signature=(model, model_name, slug, llm, base_url))]
fn observe_model<'p>(
    model: &Obj<'p>,
    model_name: Option<&str>,
    slug: Option<&str>,
    llm: &Obj<'p>,
    base_url: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = model.py();
    let m = models(py)?;
    let log = PyDict::new(py);
    let options = PyDict::new(py);
    let subscription = slug.filter(|s| !s.is_empty());
    let streamed = subscription.is_some() || !llm.getattr("disable_streaming")?.is_truthy()?;
    // A single synthetic result has no inter-event deadline.
    for (source, key) in [
        ("stream_idle_timeout", "stream_idle_timeout"),
        ("stream_first_event_timeout", "first_event_timeout"),
        ("stream_total_timeout", "total_timeout"),
    ] {
        let value = py
            .import("builtins")?
            .call_method1("float", (llm.getattr(source)?,))?
            .extract::<f64>()?;
        options.set_item(key, (streamed && value != 0.0).then_some(value))?;
    }
    if let Some(slug) = subscription {
        log.set_item("model_name", slug)?;
        log.set_item("provider", "openai-codex")?;
        log.set_item("base_url", py.None())?;
    } else {
        let name = model_name
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(llm.getattr("model")?.extract::<Option<String>>()?)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        log.set_item("model_name", &name)?;
        if let Some(url) = base_url.filter(|s| !s.is_empty()) {
            log.set_item("base_url", url)?;
        } else {
            log.set_item("base_url", llm.getattr("api_base")?)?;
        }
        if m.call_method1("_routes_via_litellm", (model,))?
            .is_truthy()?
        {
            // The provider callback already accounts for completed requests.
            log.set_item("provider", m.call_method1("_litellm_provider", (name,))?)?;
            log.set_item("route", "litellm")?;
            log.set_item("abandoned_only", true)?;
        } else {
            log.set_item("provider", "openai")?;
        }
    }
    let mut observed =
        m.getattr("request_log")?
            .call_method("RequestLoggingModel", (model,), Some(&log))?;
    if !streamed {
        observed = m.call_method1("_NonStreamingModel", (observed,))?;
    }
    options.set_item(
        "max_tool_calls_per_turn",
        llm.getattr("max_tool_calls_per_turn")?,
    )?;
    m.call_method("_TurnGuardModel", (observed,), Some(&options))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(provider_quota_pause, m)?)?;
    m.add_function(wrap_pyfunction!(unless_out_of_quota, m)?)?;
    m.add_function(wrap_pyfunction!(retry_statusless_provider_errors, m)?)?;
    m.add_function(wrap_pyfunction!(default_model_retry, m)?)?;
    m.add_function(wrap_pyfunction!(subscription_settings, m)?)?;
    m.add_function(wrap_pyfunction!(routes_via_litellm, m)?)?;
    m.add_function(wrap_pyfunction!(observe_model, m)?)
}

#[test]
fn subscription_keeps_supported_efforts() {
    for (input, expected) in [
        ("none", None),
        ("minimal", Some("low")),
        ("medium", Some("medium")),
        ("xhigh", Some("high")),
        ("max", Some("high")),
    ] {
        assert_eq!(supported_effort(Some(input)), expected);
    }
}
