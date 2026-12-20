//! LiteLLM rebuilds streamed responses without the upstream charge. Capture
//! it before the provider callback runs, keyed by the original response ID.
use super::*;
use pyo3::types::PyCFunction;

#[pyfunction]
fn chunk_parser<'p>(owner: &Obj<'p>, base: &Obj<'p>, chunk: &Dict<'p>) -> PyResult<Obj<'p>> {
    // The provider label can be lost when LiteLLM raises on an error chunk.
    cost::openrouter_chunk(chunk)?;
    let parsed = base.call_method1("chunk_parser", (owner, chunk))?;
    cost::stream_charge(chunk, &parsed)?;
    Ok(parsed)
}

#[pyfunction(signature=(owner,handler,streaming_response,sync_stream,json_mode=Some(false)))]
fn get_model_response_iterator<'p>(
    owner: &Obj<'p>,
    handler: &Obj<'p>,
    streaming_response: &Obj<'p>,
    sync_stream: bool,
    json_mode: Option<bool>,
) -> PyResult<Obj<'p>> {
    let opts = PyDict::new(owner.py());
    opts.set_item("streaming_response", streaming_response)?;
    opts.set_item("sync_stream", sync_stream)?;
    opts.set_item("json_mode", json_mode)?;
    handler.call((), Some(&opts))
}

#[pyfunction]
fn get_error_class<'p>(
    owner: &Obj<'p>,
    base: &Obj<'p>,
    error_message: &Obj<'p>,
    status_code: &Obj<'p>,
    headers: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    cost::openrouter_failure(error_message)?;
    base.call_method1(
        "get_error_class",
        (owner, error_message, status_code, headers),
    )
}

fn delegate<'p>(
    owner: &Obj<'p>,
    base: &Obj<'p>,
    name: &str,
    args: &Bound<'p, PyTuple>,
    kwargs: Option<&Dict<'p>>,
) -> PyResult<Obj<'p>> {
    let method = base
        .getattr(name)?
        .call_method1("__get__", (owner, owner.get_type()))?;
    method.call(args, kwargs)
}

#[pyfunction(signature=(owner,base,*args,**kwargs))]
fn transform_response<'p>(
    owner: &Obj<'p>,
    base: &Obj<'p>,
    args: &Bound<'p, PyTuple>,
    kwargs: Option<&Dict<'p>>,
) -> PyResult<Obj<'p>> {
    let response = delegate(owner, base, "transform_response", args, kwargs)?;
    let named = kwargs
        .map(|kw| kw.get_item("raw_response"))
        .transpose()?
        .flatten();
    if let Some(raw) = named {
        cost::response_charge(&raw)?;
    } else if args.len() > 1 {
        cost::response_charge(&args.get_item(1)?)?;
    }
    Ok(response)
}

#[pyfunction(signature=(owner,base,*args,**kwargs))]
fn transform_request<'p>(
    owner: &Obj<'p>,
    base: &Obj<'p>,
    args: &Bound<'p, PyTuple>,
    kwargs: Option<&Dict<'p>>,
) -> PyResult<Obj<'p>> {
    let body = delegate(owner, base, "transform_request", args, kwargs)?;
    let py = owner.py();
    let id = log_module(py)?
        .call_method0("current_call_context")?
        .getattr("agent_id")?;
    if id.is_truthy()? {
        let models = py.import("strix.config.models")?;
        let config = models.call_method0("load_settings")?.getattr("llm")?;
        if config.getattr("openrouter_sticky_sessions")?.is_truthy()? {
            let sessions = models.getattr("_OPENROUTER_SESSION_IDS")?;
            let uuid = py.import("uuid")?.call_method0("uuid4")?.str()?;
            let session = sessions.call_method1("setdefault", (id, uuid))?;
            body.call_method1("setdefault", ("session_id", session))?;
        }
    }
    Ok(body)
}

fn subclass<'p>(
    base: &Obj<'p>,
    name: &str,
    methods: &[(Bound<'p, PyCFunction>, &Obj<'p>)],
) -> PyResult<Obj<'p>> {
    let py = base.py();
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.config.models")?;
    let bind = py.import("functools")?.getattr("partialmethod")?;
    for (callback, extra) in methods {
        // LiteLLM reads public class attributes as JSON defaults. Resolve
        // the descriptor into an unbound function, which remains a normal
        // method on instances and is excluded from serialized settings.
        let descriptor = bind.call1((callback, *extra))?;
        let function = descriptor.call_method1("__get__", (py.None(), base))?;
        attrs.set_item(callback.getattr("__name__")?, function)?;
    }
    base.get_type().call1((name, (base,), attrs))
}

#[pyfunction(pass_module)]
pub(super) fn install_openrouter_stream_cost_capture(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let sdk = py.import("litellm")?;
    // Always inherit from the original implementations, including on reinstall.
    let source = py.import("litellm.llms.openrouter.chat.transformation")?;
    let parent = source.getattr("OpenRouterChatCompletionStreamingHandler")?;
    let handler = subclass(
        &parent,
        "_StrixOpenRouterStreamingHandler",
        &[(wrap_pyfunction!(chunk_parser, m)?, &parent)],
    )?;
    let base = source.getattr("OpenrouterConfig")?;
    let config = subclass(
        &base,
        "_StrixOpenrouterConfig",
        &[
            (wrap_pyfunction!(get_model_response_iterator, m)?, &handler),
            (wrap_pyfunction!(get_error_class, m)?, &base),
            (wrap_pyfunction!(transform_response, m)?, &base),
            (wrap_pyfunction!(transform_request, m)?, &base),
        ],
    )?;
    sdk.setattr("OpenrouterConfig", config)
}

#[test]
fn cost_hooks_are_methods_and_never_serialized_as_defaults() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "test_callbacks")?;
        let base = py.import("builtins")?.getattr("object")?;
        let child = subclass(
            &base,
            "Example",
            &[(wrap_pyfunction!(transform_response, &module)?, &base)],
        )?;
        let method = child.getattr("__dict__")?.get_item("transform_response")?;
        assert!(method.is_instance(&py.import("types")?.getattr("FunctionType")?)?);
        let instance = child.call0()?;
        assert!(instance
            .getattr("transform_response")?
            .getattr("__self__")?
            .is(&instance));
        Ok(())
    })
}
