//! Model connectivity checks and safety reviews share a stateless, tool-free
//! request shape. Keep private headers on the endpoint that owns them.
use pyo3::{
    exceptions::{PyException, PySystemExit, PyValueError},
    prelude::*,
    types::{PyDict, PyList},
};
type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;

fn trimmed(value: &Obj<'_>) -> PyResult<String> {
    if !value.is_truthy()? {
        return Ok(String::new());
    }
    value.call_method0("strip")?.extract()
}

fn payload<'p>(instructions: &str, input: &Obj<'p>, settings: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = input.py();
    let request = PyDict::new(py);
    request.set_item("system_instructions", instructions)?;
    request.set_item("input", input)?;
    request.set_item("model_settings", settings)?;
    request.set_item("tools", PyList::empty(py))?;
    request.set_item("handoffs", PyList::empty(py))?;
    request.set_item(
        "tracing",
        py.import("agents.models.interface")?
            .getattr("ModelTracing")?
            .getattr("DISABLED")?,
    )?;
    for key in [
        "output_schema",
        "previous_response_id",
        "conversation_id",
        "prompt",
    ] {
        request.set_item(key, py.None())?;
    }
    Ok(request)
}

#[pyfunction]
fn preflight_name(settings: &Obj<'_>, console: &Obj<'_>) -> PyResult<String> {
    let py = settings.py();
    let models = py.import("strix.config.models")?;
    models.call_method1("configure_sdk_model_defaults", (settings,))?;
    let llm = settings.getattr("llm")?;
    let name = trimmed(&llm.getattr("model")?)?;
    if !name.is_empty()
        && !name.contains('/')
        && !models
            .call_method1("is_known_openai_bare_model", (&name,))?
            .is_truthy()?
        && !llm.getattr("api_base")?.is_truthy()?
    {
        let panel = py
            .import("strix.interface.display")?
            .call_method1("unknown_model_panel", (name,))?;
        console.call_method1("print", (panel,))?;
        return Err(PySystemExit::new_err(1));
    }
    Ok(name)
}

#[pyfunction]
fn preflight_providers<'p>(model_name: &str, settings: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = settings.py();
    let setup = py.import("strix.interface.scan_setup")?;
    let models = py.import("strix.config.models")?;
    setup.call_method1("check_header_safe_credentials", (settings,))?;
    models.call_method1("configure_sdk_model_defaults", (settings,))?;
    let names = match models.call_method1("resolve_effort_models", (model_name, settings)) {
        Err(e) if e.is_instance_of::<PyException>(py) => {
            let err = PyErr::from_value(
                setup.call_method1("ModelConnectionError", (model_name, e.value(py)))?,
            );
            err.set_cause(py, Some(e));
            return Err(err);
        }
        result => result?,
    };
    let providers = PyDict::new(py);
    for name in names.try_iter()? {
        let name = name?;
        providers.set_item(
            &name,
            models.call_method1("provider_for_model", (&name, settings))?,
        )?;
    }
    providers.set_item(model_name, models.call_method0("StrixProvider")?)?;
    Ok(providers)
}

#[pyfunction(signature=(name,settings,*,dedupe=false))]
fn preflight_options<'p>(name: &str, settings: &Obj<'p>, dedupe: bool) -> PyResult<Dict<'p>> {
    let profile = settings.getattr(if dedupe { "dedupe" } else { "llm" })?;
    let options = PyDict::new(settings.py());
    options.set_item("model_name", name)?;
    options.set_item(
        "timeout",
        settings.getattr("llm")?.getattr("preflight_timeout")?,
    )?;
    options.set_item(
        "api_base_setting",
        if dedupe {
            "DEDUPE_LLM_API_BASE"
        } else {
            "LLM_API_BASE"
        },
    )?;
    for key in ["extra_headers", "extra_body"] {
        options.set_item(key, profile.getattr(key)?)?;
    }
    Ok(options)
}

#[pyfunction]
fn preflight_payload<'p>(
    name: &str,
    extra_headers: &Obj<'p>,
    extra_body: &Obj<'p>,
    timeout: &Obj<'p>,
) -> PyResult<Dict<'p>> {
    let py = timeout.py();
    let options = PyDict::new(py);
    options.set_item("model_name", name)?;
    options.set_item("request_timeout", timeout)?;
    options.set_item("prompt_cache", false)?;
    options.set_item("extra_headers", extra_headers)?;
    options.set_item("extra_body", extra_body)?;
    options.set_item("has_tools", false)?;
    let settings = py.import("strix.core.inputs")?.call_method(
        "make_model_settings",
        (py.None(),),
        Some(&options),
    )?;
    let input = pyo3::types::PyString::new(py, "Reply with just 'OK'.");
    payload("You are a helpful assistant.", &input, &settings)
}

#[pyclass(name = "_ApprovalReviewer", module = "strix.config", frozen)]
struct Reviewer {
    #[pyo3(get)]
    model: Py<PyAny>,
    name: String,
    options: Py<PyDict>,
}

#[pyfunction]
fn approval_reviewer(settings: &Obj<'_>, default_model: &Obj<'_>) -> PyResult<Reviewer> {
    let py = settings.py();
    let m = py.import("strix.core.action_approvals")?;
    let global = m.call_method0("load_settings")?;
    let llm = global.getattr("llm")?;
    let selected = trimmed(&settings.getattr("model")?)?;
    let name = if !selected.is_empty() {
        selected.clone()
    } else if default_model.is_truthy()? {
        trimmed(default_model)?
    } else {
        trimmed(&llm.getattr("model")?)?
    };
    if name.is_empty() {
        return Err(PyValueError::new_err(
            "Action approvals require an LLM model",
        ));
    }
    m.call_method1("configure_sdk_model_defaults", (&global,))?;
    let key = trimmed(&settings.getattr("api_key")?)?;
    let base = trimmed(&settings.getattr("api_base")?)?;
    let custom = !key.is_empty() || !base.is_empty();
    let provider = if custom {
        let credentials = PyDict::new(py);
        credentials.set_item("api_key", (!key.is_empty()).then_some(key))?;
        credentials.set_item("base_url", (!base.is_empty()).then_some(base))?;
        m.call_method("StrixProvider", (), Some(&credentials))?
    } else {
        m.call_method0("StrixProvider")?
    };
    let model = provider.call_method1("get_model", (&name,))?;
    let options = PyDict::new(py);
    options.set_item("model_name", &name)?;
    options.set_item("force_required_tool_choice", false)?;
    options.set_item("request_timeout", llm.getattr("timeout")?)?;
    options.set_item("has_tools", false)?;
    if !custom && selected.is_empty() {
        for field in ["extra_headers", "extra_body"] {
            options.set_item(field, llm.getattr(field)?)?;
        }
    }
    Ok(Reviewer {
        model: model.unbind(),
        name,
        options: options.unbind(),
    })
}

#[pymethods]
impl Reviewer {
    fn request<'p>(&self, prompt: &str, payload: &Obj<'p>, effort: &str) -> PyResult<Dict<'p>> {
        let py = payload.py();
        let options = self.options.bind(py).copy()?;
        for field in ["extra_headers", "extra_body"] {
            if !options.contains(field)? {
                options.set_item(field, PyDict::new(py))?;
            }
        }
        let mut settings = py.import("strix.core.action_approvals")?.call_method(
            "make_model_settings",
            (effort,),
            Some(&options),
        )?;
        if effort == "none" && self.name.starts_with("openrouter/") {
            let body = PyDict::new(py);
            let existing = settings.getattr("extra_body")?;
            if existing.is_truthy()? {
                body.call_method1("update", (existing,))?;
            }
            let reasoning = PyDict::new(py);
            reasoning.set_item("enabled", false)?;
            body.set_item("reasoning", reasoning)?;
            let opts = PyDict::new(py);
            opts.set_item("extra_body", body)?;
            let overrides = py.import("agents.model_settings")?.call_method(
                "ModelSettings",
                (),
                Some(&opts),
            )?;
            settings = settings.call_method1("resolve", (overrides,))?;
        }
        let opts = PyDict::new(py);
        opts.set_item("ensure_ascii", false)?;
        let input = py
            .import("json")?
            .call_method("dumps", (payload,), Some(&opts))?;
        self::payload(prompt, &input, &settings)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Reviewer>()?;
    m.add_function(wrap_pyfunction!(approval_reviewer, m)?)?;
    m.add_function(wrap_pyfunction!(preflight_name, m)?)?;
    m.add_function(wrap_pyfunction!(preflight_options, m)?)?;
    m.add_function(wrap_pyfunction!(preflight_providers, m)?)?;
    m.add_function(wrap_pyfunction!(preflight_payload, m)?)
}

#[test]
fn dedupe_never_inherits_main_headers() -> PyResult<()> {
    Python::attach(|py| {
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let settings = ns.call0()?;
        for key in ["llm", "dedupe"] {
            let profile = ns.call0()?;
            profile.setattr("preflight_timeout", 30)?;
            profile.setattr("extra_headers", key)?;
            profile.setattr("extra_body", key)?;
            settings.setattr(key, profile)?;
        }
        let opts = preflight_options("dummy", &settings, true)?;
        for key in ["extra_headers", "extra_body"] {
            assert!(opts.as_any().get_item(key)?.eq("dedupe")?);
        }
        assert!(opts
            .as_any()
            .get_item("api_base_setting")?
            .eq("DEDUPE_LLM_API_BASE")?);
        Ok(())
    })
}
