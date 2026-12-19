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

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(configure_attribution, m)?)?;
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
