//! Read model limits from the SDK catalog. Only catalog results are cached,
//! so a settings override changes the fallback even for cached misses.
use pyo3::{exceptions::PyException, prelude::*, types::PyDict};

const PREFIXES: [&str; 6] = [
    "openai/",
    "chatgpt/",
    "litellm/",
    "any-llm/",
    "ollama/",
    "ollama_chat/",
];
const DEFAULT_OUTPUT: u32 = 8192;

#[pyfunction]
fn _lookup_key(model: &str) -> &str {
    PREFIXES
        .iter()
        .find_map(|prefix| model.strip_prefix(prefix))
        .unwrap_or(model)
}

fn safe_info<'p>(py: Python<'p>, model: &str) -> PyResult<Option<Bound<'p, PyAny>>> {
    let result = py
        .import("litellm")
        .and_then(|sdk| sdk.call_method1("get_model_info", (model,)))
        .and_then(|info| py.import("builtins")?.call_method1("dict", (info,)));
    match result {
        Ok(info) => Ok(Some(info)),
        Err(e) if e.is_instance_of::<PyException>(py) => Ok(None),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn _model_info<'p>(py: Python<'p>, model: &str) -> PyResult<Bound<'p, PyDict>> {
    let key = _lookup_key(model);
    // A qualified ChatGPT lookup can initiate interactive authentication.
    let qualified = (!model.starts_with("chatgpt/")).then_some(model);
    let result = PyDict::new(py);
    for candidate in qualified.into_iter().chain([key]) {
        if let Some(info) = safe_info(py, candidate)? {
            let int = py.import("builtins")?.getattr("int")?;
            for field in ["max_input_tokens", "max_output_tokens"] {
                let mut value = info.call_method1("get", (field,))?;
                if field == "max_input_tokens" && !value.is_truthy()? {
                    value = info.call_method1("get", ("max_tokens",))?;
                }
                if value.is_truthy()? {
                    result.set_item(field, int.call1((value,))?)?;
                } else {
                    result.set_item(field, 0)?;
                }
            }
            return Ok(result);
        }
    }
    py.import("logging")?
        .call_method1("getLogger", ("strix.llm.context_budget",))?
        .call_method1(
            "debug",
            (
                "No LiteLLM model info for %r; using configured fallbacks",
                model,
            ),
        )?;
    result.set_item("max_input_tokens", 0)?;
    result.set_item("max_output_tokens", 0)?;
    Ok(result)
}

#[pyfunction(pass_module)]
fn context_window<'p>(m: &Bound<'p, PyModule>, model: &str) -> PyResult<Bound<'p, PyAny>> {
    let limit = m
        .call_method1("_model_info", (model,))?
        .get_item("max_input_tokens")?;
    if limit.is_truthy()? {
        return Ok(limit);
    }
    m.py()
        .import("strix.config")?
        .call_method0("load_settings")?
        .getattr("context")?
        .getattr("fallback_context_tokens")
}

#[pyfunction(pass_module)]
fn output_limit<'p>(m: &Bound<'p, PyModule>, model: &str) -> PyResult<Bound<'p, PyAny>> {
    let limit = m
        .call_method1("_model_info", (model,))?
        .get_item("max_output_tokens")?;
    if limit.is_truthy()? {
        return Ok(limit);
    }
    m.getattr("_DEFAULT_OUTPUT_TOKENS")
}

#[pyfunction]
fn count_tokens<'p>(py: Python<'p>, model: &str, text: &str) -> PyResult<Bound<'p, PyAny>> {
    let int = py.import("builtins")?.getattr("int")?;
    if text.is_empty() {
        return int.call0();
    }
    let args = PyDict::new(py);
    args.set_item("model", _lookup_key(model))?;
    args.set_item("text", text)?;
    let counted = py
        .import("litellm")
        .and_then(|sdk| sdk.call_method("token_counter", (), Some(&args)))
        .and_then(|count| int.call1((count,)));
    match counted {
        // Rust string lengths count UTF-8 bytes, including multibyte characters.
        Err(e) if e.is_instance_of::<PyException>(py) => int.call1((text.len(),)),
        other => other,
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let cache = m
        .py()
        .import("functools")?
        .call_method1("lru_cache", (128,))?;
    m.add(
        "_model_info",
        cache.call1((wrap_pyfunction!(_model_info, m)?,))?,
    )?;
    m.add("_DEFAULT_OUTPUT_TOKENS", DEFAULT_OUTPUT)?;
    m.add_function(wrap_pyfunction!(_lookup_key, m)?)?;
    m.add_function(wrap_pyfunction!(context_window, m)?)?;
    m.add_function(wrap_pyfunction!(output_limit, m)?)?;
    m.add_function(wrap_pyfunction!(count_tokens, m)?)?;
    Ok(())
}

#[test]
fn removes_only_one_known_prefix() {
    for prefix in PREFIXES {
        assert_eq!(
            _lookup_key(&format!("{prefix}openai/example")),
            "openai/example"
        );
    }
    assert_eq!(_lookup_key("custom/example"), "custom/example");
}
