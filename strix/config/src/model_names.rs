//! Model identifiers in local settings. Strip a single SDK adapter only.
use pyo3::{prelude::*, types::PyDict};

pub(super) fn clean(name: Option<&str>) -> &str {
    name.unwrap_or_default()
        .trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

#[pyfunction]
pub fn request_timeout_extra_args<'py>(
    py: Python<'py>,
    timeout_s: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    if !timeout_s.is_truthy()? || timeout_s.le(0)? {
        return Ok(None);
    }
    let args = PyDict::new(py);
    args.set_item("timeout", timeout_s)?;
    Ok(Some(args))
}

#[pyfunction]
pub fn _credentials_route(model_name: &str) -> String {
    let name = clean(Some(model_name)).to_lowercase();
    let inner = name
        .strip_prefix("litellm/")
        .or_else(|| name.strip_prefix("any-llm/"))
        .unwrap_or(&name);
    match inner.split_once('/') {
        Some((provider, rest)) if !rest.is_empty() => provider.to_owned(),
        _ => "openai".into(),
    }
}

#[pyfunction]
pub fn _bare_openai_name(model_name: &str) -> String {
    let name = clean(Some(model_name)).to_lowercase();
    for prefix in ["litellm/", "any-llm/", "openai/"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return rest.to_owned();
        }
    }
    name
}

#[pyfunction]
pub fn is_openrouter_model(model_name: Option<&str>) -> bool {
    clean(model_name)
        .to_ascii_lowercase()
        .contains("openrouter/")
}
#[pyfunction]
pub fn is_vercel_ai_gateway_model(model_name: Option<&str>) -> bool {
    clean(model_name)
        .to_ascii_lowercase()
        .starts_with("vercel_ai_gateway/")
}
#[pyfunction]
pub fn is_claude_model(model_name: Option<&str>) -> bool {
    clean(model_name).to_ascii_lowercase().contains("claude")
}
#[pyfunction]
pub fn is_bedrock_route(model_name: Option<&str>) -> bool {
    let name = clean(model_name).to_ascii_lowercase();
    name.starts_with("bedrock/") || name.contains("anthropic.")
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(request_timeout_extra_args, m)?)?;
    m.add_function(wrap_pyfunction!(_credentials_route, m)?)?;
    m.add_function(wrap_pyfunction!(_bare_openai_name, m)?)?;
    m.add_function(wrap_pyfunction!(is_openrouter_model, m)?)?;
    m.add_function(wrap_pyfunction!(is_vercel_ai_gateway_model, m)?)?;
    m.add_function(wrap_pyfunction!(is_claude_model, m)?)?;
    m.add_function(wrap_pyfunction!(is_bedrock_route, m)?)?;
    Ok(())
}

#[test]
fn model_names_keep_adapter_boundaries() {
    assert_eq!(_credentials_route(" ANY-LLM/OpenRouter/abc "), "openrouter");
    assert_eq!(_credentials_route("litellm/any-llm/abc"), "any-llm");
    assert_eq!(_credentials_route("provider/"), "openai");
    assert_eq!(_bare_openai_name(" litellm/OpenAI/X "), "openai/x");
    assert!(is_openrouter_model(Some("litellm/OpenRouter/X")));
    assert!(!is_openrouter_model(None));
    assert!(is_vercel_ai_gateway_model(Some(" VERCEL_AI_GATEWAY/X")));
    assert!(is_claude_model(Some("Claude-3")));
    assert!(is_bedrock_route(Some("us.anthropic.example")));
}

#[test]
fn timeout_settings_round_trip_as_json() -> PyResult<()> {
    Python::attach(|py| {
        let json = py.import("json")?;
        for raw in ["null", "0", "-1", "10", "300", "0.5"] {
            let value = json.call_method1("loads", (raw,))?;
            let args = request_timeout_extra_args(py, &value)?;
            let encoded = json.call_method1("dumps", (args,))?.extract::<String>()?;
            if matches!(raw, "null" | "0" | "-1") {
                assert_eq!(encoded, "null");
            } else {
                assert_eq!(encoded, format!("{{\"timeout\": {raw}}}"));
            }
        }
        Ok(())
    })
}
