//! Local SDK defaults. Keep provider imports lazy and never mutate a
//! caller-owned header map or install a second unobserved HTTP transport.
use super::catalog::{
    attribution_headers, bedrock_route_supports_prompt_caching, routes_through_litellm,
};
use super::model_names::{is_bedrock_route, is_claude_model};
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

type Dict<'p> = Bound<'p, PyDict>;
type Obj<'p> = Bound<'p, PyAny>;

fn merged_headers<'p>(
    existing: &Obj<'p>,
    clear: Option<&Obj<'p>>,
    extra: &Obj<'p>,
) -> PyResult<Dict<'p>> {
    let headers = PyDict::new(existing.py());
    if let Ok(current) = existing.cast::<PyDict>() {
        for (key, value) in current.iter() {
            if let Some(reserved) = clear {
                if reserved.contains(&key)? {
                    continue;
                }
            }
            headers.set_item(key, value)?;
        }
    }
    headers.call_method1("update", (extra,))?;
    Ok(headers)
}

#[pyfunction(pass_module)]
fn configure_attribution(m: &Bound<'_, PyModule>, model_name: Option<&str>) -> PyResult<()> {
    let sdk = m.py().import("litellm")?;
    let updated = merged_headers(
        &sdk.getattr("headers")?,
        Some(&m.getattr("OPENROUTER_ATTRIBUTION_HEADERS")?),
        &attribution_headers(m, model_name)?,
    )?;
    sdk.setattr("headers", (!updated.is_empty()).then_some(updated))
}

#[pyfunction(pass_module)]
fn request_headers<'p>(
    m: &Bound<'p, PyModule>,
    model_name: &str,
    extra_headers: Option<&Dict<'p>>,
) -> PyResult<Option<Dict<'p>>> {
    let defaults = attribution_headers(m, Some(model_name))?;
    let result = defaults.cast::<PyDict>()?.copy()?;
    if let Some(extra) = extra_headers {
        result.call_method1("update", (extra,))?;
    }
    Ok((!result.is_empty()).then_some(result))
}

#[pyfunction]
fn merge_litellm_headers(headers: &Dict<'_>) -> PyResult<()> {
    let sdk = headers.py().import("litellm")?;
    sdk.setattr(
        "headers",
        merged_headers(&sdk.getattr("headers")?, None, headers)?,
    )
}

#[pyfunction]
fn register_openai_client_with_headers(llm: &Obj<'_>, headers: &Dict<'_>) -> PyResult<()> {
    let py = llm.py();
    let opts = PyDict::new(py);
    let key = llm.getattr("api_key")?;
    if key.is_truthy()? {
        opts.set_item("api_key", key)?;
    } else {
        opts.set_item("api_key", "not-needed")?;
    }
    opts.set_item("base_url", llm.getattr("api_base")?)?;
    opts.set_item("default_headers", headers.copy()?)?;
    let transport = py
        .import("agents.models.openai_provider")?
        .call_method0("shared_http_client")?;
    opts.set_item("http_client", transport)?;
    let client = py
        .import("openai")?
        .call_method("AsyncOpenAI", (), Some(&opts))?;
    let flags = PyDict::new(py);
    flags.set_item("use_for_tracing", false)?;
    py.import("agents")?
        .call_method("set_default_openai_client", (client,), Some(&flags))?;
    Ok(())
}

#[pyfunction]
fn configure_extra_headers(llm: &Obj<'_>) -> PyResult<()> {
    let extra = llm.getattr("extra_headers")?;
    if extra.is_truthy()? {
        let headers = extra.cast::<PyDict>()?;
        merge_litellm_headers(headers)?;
        register_openai_client_with_headers(llm, headers)?;
    }
    Ok(())
}

#[pyfunction]
fn configure_litellm_compatibility(
    register_cost: &Obj<'_>,
    install_capture: &Obj<'_>,
) -> PyResult<()> {
    let sdk = register_cost.py().import("litellm")?;
    sdk.setattr("drop_params", true)?;
    sdk.setattr("modify_params", true)?;
    sdk.setattr("turn_off_message_logging", true)?;
    // Disabling streaming logging would also suppress reported charges.
    sdk.setattr("disable_streaming_logging", false)?;
    sdk.setattr("suppress_debug_info", true)?;
    register_cost.call0()?;
    install_capture.call0()?;
    Ok(())
}

#[pyfunction]
fn prompt_cache_extra_args<'p>(py: Python<'p>, model_name: &str) -> PyResult<Option<Dict<'p>>> {
    // LiteLLM consumes this parameter. Native clients and unmapped Bedrock
    // models would receive an unsupported field.
    let name = Some(model_name);
    if !is_claude_model(name)
        || !routes_through_litellm(name)
        || (is_bedrock_route(name) && !bedrock_route_supports_prompt_caching(py, model_name)?)
    {
        return Ok(None);
    }
    let system = PyDict::new(py);
    system.set_item("location", "message")?;
    system.set_item("role", "system")?;
    let recent = PyDict::new(py);
    recent.set_item("location", "message")?;
    recent.set_item("index", -1)?;
    let result = PyDict::new(py);
    result.set_item(
        "cache_control_injection_points",
        PyList::new(py, [system, recent])?,
    )?;
    Ok(Some(result))
}

// Apply settings through the SDK's public defaults and the same Python
// environment mapping it reads. Never include a key in a diagnostic.
fn provider_name(model: &str) -> String {
    let name = model.trim().to_lowercase();
    name.strip_prefix("litellm/")
        .or_else(|| name.strip_prefix("any-llm/"))
        .unwrap_or(&name)
        .to_owned()
}

fn fill_missing_keys(env: &Obj<'_>, missing: &Obj<'_>, key: &Obj<'_>) -> PyResult<()> {
    if missing.is_truthy()? {
        for field in missing.try_iter()? {
            let field = field?;
            if field.call_method1("endswith", ("_API_KEY",))?.is_truthy()? {
                env.call_method1("setdefault", (field, key))?;
            }
        }
    }
    Ok(())
}

#[pyfunction]
fn mirror_api_key_to_provider_env(model_name: Option<&str>, api_key: &Obj<'_>) -> PyResult<()> {
    let Some(model) = model_name.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let py = api_key.py();
    let sdk = py.import("litellm")?;
    let options = PyDict::new(py);
    options.set_item("model", provider_name(model))?;
    let report = match sdk.call_method("validate_environment", (), Some(&options)) {
        Ok(report) => report,
        Err(err) if err.is_instance_of::<pyo3::exceptions::PyException>(py) => return Ok(()),
        Err(err) => return Err(err),
    };
    fill_missing_keys(
        &py.import("os")?.getattr("environ")?,
        &report.call_method1("get", ("missing_keys",))?,
        api_key,
    )
}

/// Resolve through the public model module so application overrides and
/// secondary models use the same route selection as the default client.
#[pyfunction]
fn provider_for_model<'p>(model_name: &Obj<'p>, settings: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = model_name.py();
    let m = py.import("strix.config.models")?;
    let api = m.call_method1("resolve_api_type", (model_name, settings))?;
    let options = PyDict::new(py);
    options.set_item("use_responses", api.eq("responses")?)?;
    m.call_method("StrixProvider", (), Some(&options))
}

#[pyfunction]
fn configure_cost_callbacks(py: Python<'_>) -> PyResult<()> {
    let m = py.import("strix.config.models")?;
    configure_litellm_compatibility(
        &m.getattr("_register_litellm_cost_callback")?,
        &m.getattr("_install_openrouter_stream_cost_capture")?,
    )
}

#[pyfunction]
fn configure_sdk_api_route(model_name: &str, settings: &Obj<'_>) -> PyResult<()> {
    let m = settings.py().import("strix.config.models")?;
    let api = m.call_method1("resolve_api_type", (model_name, settings))?;
    m.getattr("logger")?
        .call_method1("info", ("OpenAI API route for %s: %s", model_name, &api))?;
    m.call_method1("set_default_openai_api", (api,))?;
    Ok(())
}

#[pyfunction]
fn configure_sdk_model_defaults(settings: &Obj<'_>) -> PyResult<()> {
    let py = settings.py();
    let m = py.import("strix.config.models")?;
    let llm = settings.getattr("llm")?;
    let sdk = py.import("agents")?;
    sdk.call_method1("set_tracing_disabled", (true,))?;
    let record = py
        .import("strix.report.state")?
        .getattr("record_llm_request")?;
    let log = m.getattr("request_log")?;
    log.call_method0("install")?;
    if settings
        .getattr("telemetry")?
        .getattr("run_record_timings")?
        .is_truthy()?
    {
        log.call_method1("register_sink", (record,))?;
    }
    let model = llm.getattr("model")?;
    if m.getattr("codex")?
        .call_method1("subscription_model", (&model,))?
        .is_truthy()?
    {
        return Ok(());
    }
    m.call_method0("_configure_litellm_compatibility")?;
    m.call_method1("_configure_attribution", (&model,))?;
    let key = llm.getattr("api_key")?;
    if key.is_truthy()? {
        let opts = PyDict::new(py);
        opts.set_item("use_for_tracing", false)?;
        sdk.call_method("set_default_openai_key", (&key,), Some(&opts))?;
        py.import("litellm")?.setattr("api_key", &key)?;
        mirror_api_key_to_provider_env(model.extract::<Option<String>>()?.as_deref(), &key)?;
    }
    let base = llm.getattr("api_base")?;
    if base.is_truthy()? {
        py.import("os")?
            .getattr("environ")?
            .set_item("OPENAI_BASE_URL", &base)?;
        py.import("litellm")?.setattr("api_base", base)?;
    }
    let name = model.extract::<Option<String>>()?.unwrap_or_default();
    m.call_method1("configure_sdk_api_route", (name, settings))?;
    m.call_method1("_configure_extra_headers", (llm,))?;
    Ok(())
}

#[test]
fn provider_defaults_leave_existing_keys_and_unrelated_settings_alone() -> PyResult<()> {
    assert_eq!(provider_name(" Any-LLM/Example/Demo "), "example/demo");
    assert_eq!(provider_name("LiteLLM/Test"), "test");
    Python::attach(|py| {
        let env = PyDict::new(py);
        env.set_item("ONE_API_KEY", "kept")?;
        let names = PyList::new(py, ["ONE_API_KEY", "TWO_API_KEY", "OTHER_SETTING"])?;
        let demo = pyo3::types::PyString::new(py, "example");
        fill_missing_keys(&env, &names, &demo)?;
        assert!(env.as_any().get_item("ONE_API_KEY")?.eq("kept")?);
        assert!(env.as_any().get_item("TWO_API_KEY")?.eq("example")?);
        assert!(!env.contains("OTHER_SETTING")?);
        Ok(())
    })
}

/// "max" is a provider extension outside the SDK's Reasoning enum. Resolve
/// replaces the whole body, so copy application fields before setting effort.
#[pyfunction(signature=(effort, extra_body=None))]
fn reasoning_settings<'p>(
    py: Python<'p>,
    effort: &str,
    extra_body: Option<&Dict<'p>>,
) -> PyResult<Obj<'p>> {
    let options = PyDict::new(py);
    if effort == "max" {
        let body = match extra_body {
            Some(fields) => fields.copy()?,
            None => PyDict::new(py),
        };
        body.set_item("reasoning_effort", effort)?;
        options.set_item("extra_body", body)?;
    } else {
        let kwargs = PyDict::new(py);
        kwargs.set_item("effort", effort)?;
        let reasoning =
            py.import("openai.types.shared")?
                .call_method("Reasoning", (), Some(&kwargs))?;
        options.set_item("reasoning", reasoning)?;
    }
    py.import("agents.model_settings")?
        .call_method("ModelSettings", (), Some(&options))
}

#[allow(clippy::too_many_arguments)]
#[pyfunction(pass_module,signature=(model_name,reasoning_effort,*,parallel_tool_calls,request_timeout,prompt_cache,extra_headers,extra_body))]
fn request_settings<'p>(
    m: &Bound<'p, PyModule>,
    model_name: &str,
    reasoning_effort: Option<&str>,
    parallel_tool_calls: Option<bool>,
    request_timeout: &Obj<'p>,
    prompt_cache: bool,
    extra_headers: Option<&Dict<'p>>,
    extra_body: Option<&Dict<'p>>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let models = py.import("strix.config.models")?;
    let options = PyDict::new(py);
    options.set_item("parallel_tool_calls", parallel_tool_calls)?;
    options.set_item("retry", models.getattr("DEFAULT_MODEL_RETRY")?)?;
    options.set_item("include_usage", true)?;
    options.set_item(
        "extra_headers",
        request_headers(m, model_name, extra_headers)?,
    )?;
    let mut args = super::model_names::request_timeout_extra_args(py, request_timeout)?;
    if prompt_cache {
        if let Some(cache) = prompt_cache_extra_args(py, model_name)? {
            let fields = args.get_or_insert_with(|| PyDict::new(py));
            fields.call_method1("update", (cache,))?;
        }
    }
    options.set_item("extra_args", args)?;
    options.set_item(
        "extra_body",
        extra_body
            .filter(|d| !d.is_empty())
            .map(|d| d.copy())
            .transpose()?,
    )?;
    let settings = models.call_method("ModelSettings", (), Some(&options))?;
    if let Some(effort) = reasoning_effort.filter(|s| *s != "none") {
        return settings.call_method1("resolve", (reasoning_settings(py, effort, extra_body)?,));
    }
    Ok(settings)
}

#[test]
fn reasoning_extension_keeps_custom_fields_without_aliasing() -> PyResult<()> {
    Python::attach(|py| {
        let fields = PyDict::new(py);
        fields.set_item("reasoning_effort", "low")?;
        fields.set_item("custom", 42)?;
        let setting = reasoning_settings(py, "max", Some(&fields))?;
        let body = setting.getattr("extra_body")?;
        assert!(body.get_item("reasoning_effort")?.eq("max")?);
        assert!(body.get_item("custom")?.eq(42)?);
        assert!(fields.as_any().get_item("reasoning_effort")?.eq("low")?);
        Ok(())
    })
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(mirror_api_key_to_provider_env, m)?)?;
    m.add_function(wrap_pyfunction!(provider_for_model, m)?)?;
    m.add_function(wrap_pyfunction!(configure_cost_callbacks, m)?)?;
    m.add_function(wrap_pyfunction!(configure_sdk_api_route, m)?)?;
    m.add_function(wrap_pyfunction!(configure_sdk_model_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(configure_attribution, m)?)?;
    m.add_function(wrap_pyfunction!(reasoning_settings, m)?)?;
    m.add_function(wrap_pyfunction!(make_model_settings, m)?)?;
    m.add_function(wrap_pyfunction!(accepts_required_tool_choice, m)?)?;
    m.add_function(wrap_pyfunction!(request_settings, m)?)?;
    m.add_function(wrap_pyfunction!(request_headers, m)?)?;
    m.add_function(wrap_pyfunction!(merge_litellm_headers, m)?)?;
    m.add_function(wrap_pyfunction!(configure_extra_headers, m)?)?;
    m.add_function(wrap_pyfunction!(register_openai_client_with_headers, m)?)?;
    m.add_function(wrap_pyfunction!(configure_litellm_compatibility, m)?)?;
    m.add_function(wrap_pyfunction!(prompt_cache_extra_args, m)?)
}

#[test]
fn provider_switch_drops_old_attribution_without_mutating_defaults() -> PyResult<()> {
    Python::attach(|py| {
        let current = PyDict::new(py);
        current.set_item("X-Title", "old")?;
        current.set_item("X-Tenant", "example")?;
        let extra = PyDict::new(py);
        extra.set_item("X-Tenant", "new")?;
        let reserved = PyList::new(py, ["X-Title"])?;
        let result = merged_headers(&current, Some(&reserved), &extra)?;
        assert!(!result.contains("X-Title")?);
        assert!(result.as_any().get_item("X-Tenant")?.eq("new")?);
        assert!(
            current.contains("X-Title")? && current.as_any().get_item("X-Tenant")?.eq("example")?
        );
        Ok(())
    })
}

#[test]
fn cache_points_are_fresh_and_only_used_on_compatible_routes() -> PyResult<()> {
    Python::attach(|py| {
        assert!(prompt_cache_extra_args(py, "claude-demo")?.is_none());
        assert!(prompt_cache_extra_args(py, "openai/claude-demo")?.is_none());
        let points = || {
            prompt_cache_extra_args(py, "anthropic/claude-demo")?
                .unwrap()
                .as_any()
                .get_item("cache_control_injection_points")
        };
        points()?.call_method0("clear")?;
        assert_eq!(points()?.len()?, 2);
        Ok(())
    })
}

#[pyfunction]
fn accepts_required_tool_choice(py: Python<'_>, model_name: Option<&str>) -> PyResult<bool> {
    let lower = model_name.unwrap_or_default().trim().to_lowercase();
    let name = lower
        .strip_prefix("litellm/")
        .or_else(|| lower.strip_prefix("any-llm/"))
        .unwrap_or(&lower);
    Ok(name.starts_with("openai/")
        || py
            .import("strix.core.inputs")?
            .call_method1("is_known_openai_bare_model", (name,))?
            .is_truthy()?)
}

#[allow(clippy::too_many_arguments)]
#[pyfunction(pass_module,signature=(reasoning_effort,*,model_name,force_required_tool_choice=false,parallel_tool_calls=false,request_timeout=None,prompt_cache=true,extra_headers=None,extra_body=None,has_tools=true))]
fn make_model_settings<'p>(
    m: &Bound<'p, PyModule>,
    mut reasoning_effort: Option<&str>,
    model_name: &str,
    force_required_tool_choice: bool,
    parallel_tool_calls: bool,
    request_timeout: Option<&Obj<'p>>,
    prompt_cache: bool,
    extra_headers: Option<&Dict<'p>>,
    extra_body: Option<&Dict<'p>>,
    has_tools: bool,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let inputs = py.import("strix.core.inputs")?;
    if matches!(reasoning_effort,Some(v) if v != "none")
        && !inputs
            .call_method1("model_supports_reasoning", (model_name,))?
            .is_truthy()?
    {
        reasoning_effort = None;
    }
    let none = py.None();
    let settings = request_settings(
        m,
        model_name,
        reasoning_effort,
        has_tools.then_some(parallel_tool_calls),
        request_timeout.unwrap_or_else(|| none.bind(py)),
        prompt_cache,
        extra_headers,
        extra_body,
    )?;
    if force_required_tool_choice
        && inputs
            .call_method1("_accepts_required_tool_choice", (model_name,))?
            .is_truthy()?
    {
        let options = PyDict::new(py);
        options.set_item("tool_choice", "required")?;
        return settings.call_method1(
            "resolve",
            (inputs.call_method("ModelSettings", (), Some(&options))?,),
        );
    }
    Ok(settings)
}
