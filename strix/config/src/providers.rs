//! SDK-compatible provider types. Keep per-endpoint credentials off the
//! shared provider defaults, including for secondary report models.
use pyo3::{
    prelude::*,
    types::{PyCFunction, PyDict},
};

type Obj<'p> = Bound<'p, PyAny>;
fn base(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("agents.models.multi_provider")?
        .getattr("MultiProvider")
}
fn models(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.config.models")
}

#[pyfunction(signature=(provider,api_key,base_url))]
fn endpoint_init(provider: &Obj<'_>, api_key: &Obj<'_>, base_url: &Obj<'_>) -> PyResult<()> {
    provider.setattr("_api_key", api_key)?;
    provider.setattr("_base_url", base_url)
}

#[pyfunction]
fn endpoint_model<'p>(provider: &Obj<'p>, model_name: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = provider.py();
    let sdk = py.import("agents.extensions.models.litellm_model")?;
    let name = if model_name.is_truthy()? {
        model_name.clone()
    } else {
        py.import("agents.models.default_models")?
            .call_method0("get_default_model")?
    };
    let options = PyDict::new(py);
    options.set_item("model", name)?;
    options.set_item("api_key", provider.getattr("_api_key")?)?;
    options.set_item("base_url", provider.getattr("_base_url")?)?;
    sdk.call_method("LitellmModel", (), Some(&options))
}

#[pyfunction(signature=(provider,*,api_key=None,base_url=None,use_responses=None,**kwargs))]
fn init(
    provider: &Obj<'_>,
    api_key: Option<&Obj<'_>>,
    base_url: Option<&Obj<'_>>,
    use_responses: Option<bool>,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<()> {
    let py = provider.py();
    let opts = match kwargs {
        Some(fields) => fields.copy()?,
        None => PyDict::new(py),
    };
    for key in ["openai_api_key", "openai_base_url", "openai_use_responses"] {
        if opts.contains(key)? {
            return Err(pyo3::exceptions::PyTypeError::new_err(format!(
                "multiple values for keyword argument '{key}'"
            )));
        }
    }
    let custom = base_url
        .map(|value| value.is_truthy())
        .transpose()?
        .unwrap_or(false);
    opts.set_item("openai_api_key", api_key)?;
    opts.set_item("openai_base_url", base_url)?;
    opts.set_item(
        "openai_use_responses",
        use_responses.or(custom.then_some(false)),
    )?;
    base(py)?.call_method("__init__", (provider,), Some(&opts))?;
    provider.setattr("_override_api_key", api_key)?;
    provider.setattr("_override_base_url", base_url)
}

#[pyfunction]
fn fallback<'p>(provider: &Obj<'p>, prefix: &str) -> PyResult<Obj<'p>> {
    let py = provider.py();
    if prefix == "litellm" {
        let key = provider.getattr("_override_api_key")?;
        let url = provider.getattr("_override_base_url")?;
        if key.is_truthy()? || url.is_truthy()? {
            return models(py)?.call_method1("_CredentialedLitellmProvider", (key, url));
        }
    }
    base(py)?.call_method1("_create_fallback_provider", (provider, prefix))
}

#[pyfunction(signature=(provider,*,original_model_name,prefix,stripped_model_name))]
fn resolve<'p>(
    provider: &Obj<'p>,
    original_model_name: &str,
    prefix: &str,
    stripped_model_name: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = provider.py();
    if matches!(prefix, "openai" | "litellm" | "any-llm") {
        let opts = PyDict::new(py);
        opts.set_item("original_model_name", original_model_name)?;
        opts.set_item("prefix", prefix)?;
        opts.set_item("stripped_model_name", stripped_model_name)?;
        return base(py)?.call_method("_resolve_prefixed_model", (provider,), Some(&opts));
    }
    let name = match (prefix, stripped_model_name) {
        ("ollama", Some(s)) if !s.is_empty() => format!("ollama_chat/{s}"),
        _ => original_model_name.to_owned(),
    };
    let selected = provider.call_method1("_get_fallback_provider", ("litellm",))?;
    Ok((selected, name).into_pyobject(py)?.into_any())
}

#[pyfunction]
fn get_model<'p>(provider: &Obj<'p>, model_name: Option<&str>) -> PyResult<Obj<'p>> {
    let py = provider.py();
    let m = models(py)?;
    let llm = m.call_method0("load_settings")?.getattr("llm")?;
    let codex = m.getattr("codex")?;
    let slug = codex.call_method1("subscription_model", (model_name,))?;
    let model = if slug.is_truthy()? {
        let opts = PyDict::new(py);
        opts.set_item("reasoning_effort", llm.getattr("reasoning_effort")?)?;
        m.call_method(
            "_CodexResponsesModel",
            (&slug, codex.call_method0("get_subscription_client")?),
            Some(&opts),
        )?
    } else {
        base(py)?.call_method1("get_model", (provider, model_name))?
    };
    py.import("strix.config")?.call_method1(
        "observe_model",
        (
            model,
            model_name,
            slug,
            llm,
            provider.getattr("_override_base_url")?,
        ),
    )
}

pub(super) fn provider_class<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Obj<'p>> {
    let py = m.py();
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.config.models")?;
    let partial = py.import("functools")?.getattr("partialmethod")?;
    let bind = |field: &str, method: Bound<'p, PyCFunction>| {
        attrs.set_item(field, partial.call1((method,))?)
    };
    let parent = if name == "StrixProvider" {
        attrs.set_item(
            "__doc__",
            "SDK multi-provider with per-endpoint settings and request accounting.",
        )?;
        bind("__init__", wrap_pyfunction!(init, m)?)?;
        bind("_create_fallback_provider", wrap_pyfunction!(fallback, m)?)?;
        bind("_resolve_prefixed_model", wrap_pyfunction!(resolve, m)?)?;
        bind("get_model", wrap_pyfunction!(get_model, m)?)?;
        base(py)?
    } else {
        attrs.set_item(
            "__doc__",
            "LiteLLM provider bound to one endpoint and its API key.",
        )?;
        bind("__init__", wrap_pyfunction!(endpoint_init, m)?)?;
        bind("get_model", wrap_pyfunction!(endpoint_model, m)?)?;
        py.import("agents.models.interface")?
            .getattr("ModelProvider")?
    };
    parent.get_type().call1((name, (&parent,), attrs))
}
