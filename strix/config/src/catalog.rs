//! Static SDK metadata and local settings validation. Catalog data is read
//! on demand, so importing configuration does not load the provider SDK.
use super::model_names::{
    _bare_openai_name, _credentials_route, clean, is_openrouter_model, is_vercel_ai_gateway_model,
};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};

type Obj<'p> = Bound<'p, PyAny>;
const PREFIX: &str = "chatgpt/";

#[pyfunction]
fn subscription_model(model_name: Option<&str>) -> Option<&str> {
    let name = clean(model_name);
    if name.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX) && name.len() > PREFIX.len() {
        Some(&name[PREFIX.len()..])
    } else {
        None
    }
}

#[pyfunction]
fn auth_mode(model_name: Option<&str>) -> &'static str {
    if subscription_model(model_name).is_some() {
        "subscription"
    } else {
        "api_key"
    }
}

#[pyfunction]
fn resolve_effort_models<'p>(main_model: &str, settings: &Obj<'p>) -> PyResult<Obj<'p>> {
    let llm = settings.getattr("llm")?;
    let names = llm.getattr("effort_models")?;
    for row in names.try_iter()? {
        let name = row?.extract::<String>()?;
        // Do not share provider credentials across incompatible settings.
        if auth_mode(Some(&name)) != auth_mode(Some(main_model))
            || (!llm.getattr("api_base")?.is_truthy()?
                && _credentials_route(&name) != _credentials_route(main_model))
        {
            return Err(PyValueError::new_err(format!("STRIX_EFFORT_LLMS={name} is on a different provider than STRIX_LLM={main_model}. It uses the main model's key and endpoint, so both must be on the same provider.")));
        }
    }
    Ok(names)
}

#[pyfunction]
fn _catalog_entry<'p>(py: Python<'p>, model_name: &str) -> PyResult<Option<Bound<'p, PyDict>>> {
    let catalog = py.import("litellm")?.getattr("model_cost")?;
    let name = _bare_openai_name(model_name);
    let mut row = catalog.call_method1("get", (&name,))?;
    if row.is_none() {
        if let Some((_, slug)) = name.rsplit_once('/') {
            row = catalog.call_method1("get", (slug,))?;
        }
    }
    Ok(row.cast_into::<PyDict>().ok())
}

#[pyfunction]
fn _catalog_supported_endpoints(py: Python<'_>, model_name: &str) -> PyResult<Vec<String>> {
    let Some(row) = _catalog_entry(py, model_name)? else {
        return Ok(vec![]);
    };
    let Some(endpoints) = row.get_item("supported_endpoints")? else {
        return Ok(vec![]);
    };
    let Ok(names) = endpoints.cast::<PyList>() else {
        return Ok(vec![]);
    };
    names.iter().map(|n| Ok(n.str()?.to_string())).collect()
}

#[pyfunction]
fn resolve_api_type(model_name: &str, settings: &Obj<'_>) -> PyResult<String> {
    let configured = settings.getattr("llm")?.getattr("api_type")?;
    if !configured.is_none() {
        return configured.extract();
    }
    let endpoints = _catalog_supported_endpoints(settings.py(), model_name)?;
    Ok(if endpoints.iter().any(|e| e == "/v1/responses") {
        "responses"
    } else {
        "chat_completions"
    }
    .into())
}

fn capability(py: Python<'_>, model_name: &str, key: &str, unknown: bool) -> PyResult<bool> {
    let Some(entry) = _catalog_entry(py, model_name)? else {
        return Ok(unknown);
    };
    entry.call_method1("get", (key,))?.is_truthy()
}

#[pyfunction]
fn model_supports_images(py: Python<'_>, model_name: &str) -> PyResult<bool> {
    capability(py, model_name, "supports_vision", true)
}
#[pyfunction]
fn model_supports_reasoning(py: Python<'_>, model_name: &str) -> PyResult<bool> {
    capability(py, model_name, "supports_reasoning", false)
}

#[pyfunction]
fn is_known_openai_bare_model(py: Python<'_>, model_name: &str) -> PyResult<bool> {
    let name = clean(Some(model_name)).to_lowercase();
    if name.is_empty() || name.contains('/') {
        return Ok(false);
    }
    let row = py
        .import("litellm")?
        .getattr("model_cost")?
        .call_method1("get", (name,))?;
    Ok(row.is_truthy()?
        && row
            .call_method1("get", ("litellm_provider",))?
            .eq("openai")?)
}

#[pyfunction]
fn _prompt_cache_name_candidates(model_name: Option<&str>) -> Vec<String> {
    let name = clean(model_name).to_lowercase();
    let mut rest = name
        .strip_prefix("litellm/")
        .or_else(|| name.strip_prefix("bedrock/"))
        .unwrap_or(&name);
    let mut names = vec![rest.to_owned()];
    while let Some((_, suffix)) = rest.split_once('.') {
        rest = suffix;
        names.push(rest.to_owned());
    }
    names
}

#[pyfunction(pass_module)]
pub(super) fn attribution_headers<'p>(
    m: &Bound<'p, PyModule>,
    model_name: Option<&str>,
) -> PyResult<Obj<'p>> {
    if is_openrouter_model(model_name) {
        m.getattr("OPENROUTER_ATTRIBUTION_HEADERS")
    } else if is_vercel_ai_gateway_model(model_name) {
        m.getattr("APP_ATTRIBUTION_HEADERS")
    } else {
        Ok(PyDict::new(m.py()).into_any())
    }
}

#[pyfunction]
pub(super) fn bedrock_route_supports_prompt_caching(
    py: Python<'_>,
    model_name: &str,
) -> PyResult<bool> {
    // SDK versions differ in which catalog aliases their checker accepts.
    let sdk = py.import("litellm")?;
    let getattr = py.import("builtins")?.getattr("getattr")?;
    let utils = getattr.call1((&sdk, "utils", py.None()))?;
    let checker = getattr.call1((utils, "supports_prompt_caching", py.None()))?;
    for candidate in _prompt_cache_name_candidates(Some(model_name)) {
        if !checker.is_none() {
            match checker.call1((&candidate,)).and_then(|v| v.is_truthy()) {
                Ok(true) => return Ok(true),
                Err(e) if !e.is_instance_of::<pyo3::exceptions::PyException>(py) => return Err(e),
                _ => {}
            }
        }
        let row = sdk
            .getattr("model_cost")?
            .call_method1("get", (&candidate,))?;
        if row.is_truthy()?
            && row
                .call_method1("get", ("supports_prompt_caching",))?
                .is_truthy()?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
pub(super) fn routes_through_litellm(model_name: Option<&str>) -> bool {
    let name = clean(model_name);
    if subscription_model(Some(name)).is_some() {
        return false;
    }
    name.split_once('/').is_some_and(|(prefix, rest)| {
        !rest.is_empty()
            && !prefix.eq_ignore_ascii_case("openai")
            && !prefix.eq_ignore_ascii_case("any-llm")
    })
}

// Accept the same four paste formats as the CLI. This only parses local
// text; state verification and token exchange stay with the login caller.
type Redirect = (Option<String>, Option<String>);

fn redirect_fields(py: Python<'_>, text: &str) -> PyResult<Redirect> {
    let query = py
        .import("urllib.parse")?
        .call_method1("parse_qs", (text,))?;
    let first = |key: &str| -> PyResult<Option<String>> {
        let values = query.call_method1("get", (key,))?;
        if values.is_truthy()? {
            values.get_item(0)?.extract()
        } else {
            Ok(None)
        }
    };
    Ok((first("code")?, first("state")?))
}

#[pyfunction]
fn parse_redirect_input(py: Python<'_>, value: Option<&str>) -> PyResult<Redirect> {
    let text = clean(value);
    if text.is_empty() {
        return Ok((None, None));
    }
    match py.import("urllib.parse")?.call_method1("urlparse", (text,)) {
        Ok(url) if url.getattr("scheme")?.is_truthy()? && url.getattr("query")?.is_truthy()? => {
            return redirect_fields(py, &url.getattr("query")?.extract::<String>()?);
        }
        Err(err) if !err.is_instance_of::<PyValueError>(py) => return Err(err),
        _ => {}
    }
    if let Some((code, state)) = text.split_once('#') {
        let nonempty = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        return Ok((nonempty(code), nonempty(state)));
    }
    if text.contains("code=") {
        return redirect_fields(py, text);
    }
    Ok((Some(text.to_owned()), None))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let app = PyDict::new(m.py());
    app.set_item("HTTP-Referer", "https://strix.ai")?;
    app.set_item("X-Title", "Strix")?;
    let router = app.copy()?;
    router.set_item("X-OpenRouter-Categories", "security,agent-framework")?;
    m.add("APP_ATTRIBUTION_HEADERS", app)?;
    m.add("OPENROUTER_ATTRIBUTION_HEADERS", router)?;
    m.add("SUBSCRIPTION_PREFIX", PREFIX)?;
    m.add_function(wrap_pyfunction!(parse_redirect_input, m)?)?;
    m.add_function(wrap_pyfunction!(subscription_model, m)?)?;
    m.add_function(wrap_pyfunction!(auth_mode, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_effort_models, m)?)?;
    m.add_function(wrap_pyfunction!(_catalog_entry, m)?)?;
    m.add_function(wrap_pyfunction!(_catalog_supported_endpoints, m)?)?;
    m.add_function(wrap_pyfunction!(uses_chat_completions_tool_schema, m)?)?;
    m.add_function(wrap_pyfunction!(supports_strict_tool_schemas, m)?)?;
    m.add_function(wrap_pyfunction!(_is_azure_route, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_api_type, m)?)?;
    m.add_function(wrap_pyfunction!(model_supports_images, m)?)?;
    m.add_function(wrap_pyfunction!(model_supports_reasoning, m)?)?;
    m.add_function(wrap_pyfunction!(is_known_openai_bare_model, m)?)?;
    m.add_function(wrap_pyfunction!(_prompt_cache_name_candidates, m)?)?;
    m.add_function(wrap_pyfunction!(routes_through_litellm, m)?)?;
    m.add_function(wrap_pyfunction!(bedrock_route_supports_prompt_caching, m)?)?;
    m.add_function(wrap_pyfunction!(attribution_headers, m)?)
}

#[test]
fn subscription_requires_a_nonempty_slug() {
    assert_eq!(
        subscription_model(Some(" ChatGPT/CaseSensitive ")),
        Some("CaseSensitive")
    );
    assert_eq!(auth_mode(Some("chatgpt/")), "api_key");
    assert_eq!(auth_mode(Some("litellm/chatgpt/demo")), "api_key");
    assert_eq!(
        _prompt_cache_name_candidates(Some("bedrock/us.vendor.Name")),
        ["us.vendor.name", "vendor.name", "name"]
    );
}

#[pyfunction]
fn uses_chat_completions_tool_schema(model_name: &str, settings: &Obj<'_>) -> PyResult<bool> {
    let name = clean(Some(model_name)).to_lowercase();
    if subscription_model(Some(model_name)).is_some() {
        return Ok(false);
    }
    if name.contains('/') && !name.starts_with("openai/") {
        return Ok(true);
    }
    Ok(resolve_api_type(model_name, settings)? == "chat_completions")
}

#[pyfunction]
fn _is_azure_route(py: Python<'_>, model_name: &str, api_base: Option<&str>) -> PyResult<bool> {
    if matches!(
        _credentials_route(model_name).as_str(),
        "azure" | "azure_ai"
    ) {
        return Ok(true);
    }
    let Some(url) = api_base.filter(|base| !base.is_empty()) else {
        return Ok(false);
    };
    let host = py
        .import("urllib.parse")?
        .call_method1("urlparse", (url,))?
        .getattr("hostname")?
        .extract::<Option<String>>()?
        .unwrap_or_default()
        .to_lowercase();
    Ok([
        ".openai.azure.com",
        ".services.ai.azure.com",
        ".models.ai.azure.com",
    ]
    .iter()
    .any(|suffix| host.ends_with(suffix)))
}

/// Keep the existing compatibility rules for providers that limit the
/// number of strict schemas or reject mixed schema modes.
#[pyfunction(signature=(model_name,api_base=None))]
fn supports_strict_tool_schemas(
    py: Python<'_>,
    model_name: &str,
    api_base: Option<&str>,
) -> PyResult<bool> {
    let name = clean(Some(model_name)).to_lowercase();
    if ["deepseek", "anthropic", "claude", "sonnet", "opus", "haiku"]
        .iter()
        .any(|marker| name.contains(marker))
    {
        return Ok(false);
    }
    Ok(!_is_azure_route(py, &name, api_base)?)
}

#[test]
fn deployment_aliases_use_hostname_boundaries() -> PyResult<()> {
    Python::attach(|py| {
        for name in [
            "azure/example",
            "any-llm/azure_ai/demo",
            " Example/Claude ",
            "example/DeepSeek",
        ] {
            assert!(!supports_strict_tool_schemas(py, name, None)?);
        }
        assert!(!supports_strict_tool_schemas(
            py,
            "demo",
            Some("https://one.OPENAI.azure.com:443/path")
        )?);
        assert!(supports_strict_tool_schemas(
            py,
            "demo",
            Some("https://example.org/one.openai.azure.com")
        )?);
        Ok(())
    })
}
