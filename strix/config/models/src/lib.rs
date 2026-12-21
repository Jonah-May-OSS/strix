//! SDK configuration and compatibility exports. Each response owns its
//! own counters, deadline and iterator. Never share them across callers.
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};
type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;
type Object = Py<PyAny>;
mod stream;

#[pyfunction(signature=(owner,model,openai_client,*,reasoning_effort=None))]
fn init_subscription(
    owner: &Obj<'_>,
    model: &Obj<'_>,
    openai_client: &Obj<'_>,
    reasoning_effort: Option<&Obj<'_>>,
) -> PyResult<()> {
    owner
        .py()
        .import("agents.models.openai_responses")?
        .getattr("OpenAIResponsesModel")?
        .call_method1("__init__", (owner, model, openai_client))?;
    owner.setattr("_reasoning_effort", reasoning_effort)
}

#[pyfunction]
fn settings<'p>(owner: &Obj<'p>, model_settings: &Obj<'p>) -> PyResult<Obj<'p>> {
    owner.py().import("strix.config")?.call_method1(
        "subscription_settings",
        (model_settings, owner.getattr("_reasoning_effort")?),
    )
}

#[pyfunction(signature=(owner,*args,stream=false,**kwargs))]
fn fetch<'p>(
    owner: &Obj<'p>,
    args: &Bound<'p, PyTuple>,
    stream: bool,
    kwargs: Option<&Bound<'p, PyDict>>,
) -> PyResult<Obj<'p>> {
    let py = owner.py();
    let kwargs = kwargs.cloned().unwrap_or_else(|| PyDict::new(py));
    py.import("strix.config.codex")?
        .call_method1("fetch_response", (owner, args, stream, kwargs))
}

#[pyfunction]
fn as_guardrail<'p>(owner: &Obj<'p>, exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    owner
        .py()
        .import("strix.config.codex")?
        .call_method1("as_guardrail", (owner, exc))
}

fn sdk_classes(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let method = py.import("functools")?.getattr("partialmethod")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    for (name, func) in [
        ("__init__", wrap_pyfunction!(init_subscription, m)?),
        ("_codex_settings", wrap_pyfunction!(settings, m)?),
        ("_fetch_response", wrap_pyfunction!(fetch, m)?),
        ("_as_guardrail", wrap_pyfunction!(as_guardrail, m)?),
        ("_guarded", wrap_pyfunction!(stream::guarded, m)?),
    ] {
        attrs.set_item(name, method.call1((func,))?)?;
    }
    attrs.set_item(
        "_aclose",
        py.import("builtins")?.call_method1(
            "staticmethod",
            (m.getattr("codex")?.getattr("close_events")?,),
        )?,
    )?;
    let base = m.getattr("OpenAIResponsesModel")?;
    let name = "_CodexResponsesModel";
    m.add(name, base.get_type().call1((name, (&base,), attrs))?)?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", m.name()?)?;
    attrs.set_item(
        "__doc__",
        "Bound SDK response volume and duration, and repair malformed history before reuse.",
    )?;
    attrs.set_item(
        "_response",
        method.call1((wrap_pyfunction!(stream::response, m)?,))?,
    )?;
    attrs.set_item(
        "_events",
        method.call1((wrap_pyfunction!(stream::events, m)?,))?,
    )?;
    let model = m.getattr("Model")?;
    let name = "_TurnGuardModel";
    m.add(
        name,
        model
            .get_type()
            .call1((name, (m.getattr("ResponseLimits")?, &model), attrs))?,
    )
}

#[pymodule(gil_used = true)]
fn models(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    for (module, names) in [
        ("agents", &["set_default_openai_api"][..]),
        ("agents.model_settings", &["ModelSettings"]),
        ("agents.models.interface", &["Model", "ModelProvider"]),
        ("agents.models.multi_provider", &["MultiProvider"]),
        ("agents.models.openai_responses", &["OpenAIResponsesModel"]),
        ("strix.agents.prompt", &["CACHE_POINT"]),
        ("strix.config.loader", &["load_settings"]),
        (
            "strix.config.tool_call_limits",
            &[
                "ResponseLimits",
                "guard_event",
                "sanitize_input",
                "split_model_prefix",
            ],
        ),
        ("strix.llm.provider_errors", &["classify_provider_failure"]),
    ] {
        let src = py.import(module)?;
        for &name in names {
            m.add(name, src.getattr(name)?)?;
        }
    }
    let config = py.import("strix.config")?;
    let diagnostics = py.import("strix.telemetry.diagnostics")?;
    let log = py.import("strix.llm.request_log")?;
    m.add("config", &config)?;
    m.add("codex", py.import("strix.config.codex")?)?;
    m.add("request_log", &log)?;
    m.add("diagnostics", &diagnostics)?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("_NonStreamingModel", log.getattr("_NonStreamingModel")?)?;
    m.add("_OPENROUTER_SESSION_IDS", PyDict::new(py))?;
    m.add(
        "DEFAULT_MODEL_RETRY",
        config.call_method0("default_model_retry")?,
    )?;
    for name in [
        "routes_through_litellm",
        "bedrock_route_supports_prompt_caching",
        "APP_ATTRIBUTION_HEADERS",
        "OPENROUTER_ATTRIBUTION_HEADERS",
        "attribution_headers",
        "resolve_api_type",
        "resolve_effort_models",
        "model_supports_reasoning",
        "model_supports_images",
        "is_known_openai_bare_model",
        "_catalog_entry",
        "_catalog_supported_endpoints",
        "_prompt_cache_name_candidates",
        "_bare_openai_name",
        "_credentials_route",
        "is_bedrock_route",
        "is_claude_model",
        "is_openrouter_model",
        "is_vercel_ai_gateway_model",
        "request_timeout_extra_args",
        "provider_quota_pause",
        "StrixProvider",
        "_CredentialedLitellmProvider",
        "configure_sdk_model_defaults",
        "configure_sdk_api_route",
        "provider_for_model",
        "uses_chat_completions_tool_schema",
        "supports_strict_tool_schemas",
        "_is_azure_route",
    ] {
        m.add(name, config.getattr(name)?)?;
    }
    m.add(
        "_unless_out_of_quota",
        config.getattr("unless_out_of_quota")?,
    )?;
    m.add(
        "_retry_statusless_provider_errors",
        config.getattr("retry_statusless_provider_errors")?,
    )?;
    m.add("_routes_via_litellm", config.getattr("routes_via_litellm")?)?;
    m.add(
        "_mirror_api_key_to_provider_env",
        config.getattr("mirror_api_key_to_provider_env")?,
    )?;
    m.add(
        "_configure_litellm_compatibility",
        config.getattr("configure_cost_callbacks")?,
    )?;
    m.add(
        "_configure_attribution",
        config.getattr("configure_attribution")?,
    )?;
    m.add(
        "_configure_extra_headers",
        config.getattr("configure_extra_headers")?,
    )?;
    m.add(
        "_merge_litellm_headers",
        config.getattr("merge_litellm_headers")?,
    )?;
    m.add(
        "_register_openai_client_with_headers",
        config.getattr("register_openai_client_with_headers")?,
    )?;
    for name in ["_completed_stream_event", "_response_usage"] {
        m.add(name, diagnostics.getattr(name)?)?;
    }
    m.add(
        "_litellm_provider",
        diagnostics.getattr("litellm_provider")?,
    )?;
    m.add(
        "_register_litellm_cost_callback",
        diagnostics.getattr("register_cost_callback")?,
    )?;
    m.add(
        "_install_openrouter_stream_cost_capture",
        diagnostics.getattr("install_openrouter_stream_cost_capture")?,
    )?;
    for (name, source) in [
        ("_guard_event", "guard_event"),
        ("_sanitize_input", "sanitize_input"),
        ("_split_cached_prefix", "split_model_prefix"),
    ] {
        m.add(name, m.getattr(source)?)?;
    }
    m.add_function(wrap_pyfunction!(stream::_with_timeouts, m)?)?;
    m.add_function(wrap_pyfunction!(stream::_aclose, m)?)?;
    sdk_classes(m)
}
