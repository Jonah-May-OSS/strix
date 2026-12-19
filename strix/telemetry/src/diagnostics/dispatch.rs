//! Keep context in Python ContextVars so asyncio tasks inherit it correctly.
//! The registry belongs to the interpreter, never a process-global Rust static.
use super::*;
type Module<'p> = Bound<'p, PyModule>;

#[pyfunction(pass_module)]
fn bind_call_context<'p>(
    m: &Module<'p>,
    agent_id: &Obj<'p>,
    agent_name: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let context = log_module(m.py())?.call_method1("LlmCallContext", (agent_id, agent_name))?;
    m.getattr("_call_context")?.call_method1("set", (context,))
}

#[pyfunction(pass_module)]
fn current_call_context<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let fallback = log_module(m.py())?.getattr("_DEFAULT_CALL_CONTEXT")?;
    m.getattr("_call_context")?.call_method1("get", (fallback,))
}

#[pyfunction(pass_module)]
fn reset_call_context(m: &Module<'_>, token: &Obj<'_>) -> PyResult<()> {
    m.getattr("_call_context")?
        .call_method1("reset", (token,))?;
    Ok(())
}

#[pyfunction(pass_module)]
fn set_retry_attempt(m: &Module<'_>, attempt: &Obj<'_>) -> PyResult<()> {
    let context = current_call_context(m)?;
    let next = log_module(m.py())?.call_method1(
        "LlmCallContext",
        (
            context.getattr("agent_id")?,
            context.getattr("agent_name")?,
            attempt,
        ),
    )?;
    m.getattr("_call_context")?.call_method1("set", (next,))?;
    Ok(())
}

#[pyfunction(pass_module,signature=(provider,error_type=None))]
fn record_upstream_provider(
    m: &Module<'_>,
    provider: &Obj<'_>,
    error_type: Option<&Obj<'_>>,
) -> PyResult<()> {
    let reply = m.getattr("_http_reply")?.call_method0("get")?;
    if !reply.is_none() {
        for (name, v) in [
            ("upstream_provider", Some(provider)),
            ("upstream_error_type", error_type),
        ] {
            if let Some(v) = v {
                if v.is_instance_of::<PyString>() && v.is_truthy()? {
                    reply.setattr(name, v)?;
                }
            }
        }
    }
    Ok(())
}

#[pyfunction(pass_module)]
fn _record_http_reply(m: &Module<'_>, response: &Obj<'_>) -> PyResult<()> {
    let reply = m.getattr("_http_reply")?.call_method0("get")?;
    if !reply.is_none() {
        reply.setattr("status_code", response.getattr("status_code")?)?;
        let items = response.getattr("headers")?.call_method0("items")?;
        reply.setattr(
            "headers",
            m.py().import("builtins")?.call_method1("dict", (items,))?,
        )?;
    }
    Ok(())
}

#[pyfunction]
fn observe_http_client(client: &Obj<'_>) -> PyResult<()> {
    let py = client.py();
    let callback = log_module(py)?.getattr("record_http_reply")?;
    let hooks = client.getattr("event_hooks")?;
    let existing = hooks.call_method1("get", ("response", PyList::empty(py)))?;
    let responses = py.import("builtins")?.call_method1("list", (existing,))?;
    if !responses.contains(&callback)? {
        responses.call_method1("append", (callback,))?;
        let updated = PyDict::new(py);
        updated.call_method1("update", (hooks,))?;
        updated.set_item("response", responses)?;
        client.setattr("event_hooks", updated)?;
    }
    Ok(())
}

// PyO3 has already caught the exception. Pass it explicitly to preserve
// the traceback and let cancellation and other BaseExceptions propagate.
fn report_exception(
    m: &Module<'_>,
    level: &str,
    args: &Bound<'_, PyTuple>,
    e: PyErr,
) -> PyResult<()> {
    let py = m.py();
    if !e.is_instance_of::<PyException>(py) {
        return Err(e);
    }
    let info = fields!(py,"exc_info"=>e.value(py));
    log_module(py)?
        .getattr("logger")?
        .call_method(level, args, Some(&info))?;
    Ok(())
}

#[pyfunction(pass_module)]
fn install(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let sinks = m.getattr("_sinks")?.cast_into::<PyList>()?;
    let default = m.getattr("_log_line_sink")?;
    if !sinks.contains(&default)? {
        sinks.insert(0, default)?;
    }
    let shared = py
        .import("agents.models.openai_provider")
        .and_then(|provider| provider.call_method0("shared_http_client"))
        .and_then(|client| observe_http_client(&client));
    if let Err(e) = shared {
        let args = PyTuple::new(py, ["could not observe the SDK's shared HTTP client"])?;
        report_exception(m, "warning", &args, e)?;
    }
    if m.getattr("_litellm_logger")?.is_none() {
        let callbacks = py.import("litellm")?.getattr("callbacks")?;
        let capture = log_module(py)?.call_method0("_build_litellm_logger")?;
        if !callbacks.contains(&capture)? {
            callbacks.call_method1("append", (&capture,))?;
        }
        m.setattr("_litellm_logger", capture)?;
    }
    Ok(())
}

#[pyfunction(pass_module)]
fn register_sink(m: &Module<'_>, sink: &Obj<'_>) -> PyResult<()> {
    let sinks = m.getattr("_sinks")?.cast_into::<PyList>()?;
    if !sinks.contains(sink)? {
        sinks.append(sink)?;
    }
    install(m)
}

#[pyfunction(pass_module)]
fn unregister_sink(m: &Module<'_>, sink: &Obj<'_>) -> PyResult<()> {
    match m.getattr("_sinks")?.call_method1("remove", (sink,)) {
        Err(e) if !e.is_instance_of::<PyValueError>(m.py()) => Err(e),
        _ => Ok(()),
    }
}

#[pyfunction(pass_module)]
fn emit(m: &Module<'_>, event: &Obj<'_>) -> PyResult<()> {
    // A callback may change subscriptions while an event is being delivered.
    let snapshot = m.getattr("_sinks")?.cast::<PyList>()?.to_tuple();
    for sink in snapshot.iter() {
        if let Err(e) = sink.call1((event,)) {
            let args = PyTuple::new(
                m.py(),
                [
                    PyString::new(m.py(), "LLM request log sink %r failed").into_any(),
                    sink,
                ],
            )?;
            report_exception(m, "error", &args, e)?;
        }
    }
    Ok(())
}

#[pyfunction(pass_module,signature=(kwargs,response,start,end,*,outcome))]
fn _dispatch<'p>(
    m: &Module<'p>,
    kwargs: &Obj<'p>,
    response: &Obj<'p>,
    start: &Obj<'p>,
    end: &Obj<'p>,
    outcome: &str,
) -> PyResult<()> {
    match event_from_litellm(kwargs, response, start, end, outcome) {
        Ok(event) => emit(m, &event),
        Err(e) => {
            let args = PyTuple::new(
                m.py(),
                ["could not build LLM request event from LiteLLM callback"],
            )?;
            report_exception(m, "error", &args, e)
        }
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let var = py.import("contextvars")?.getattr("ContextVar")?;
    m.add("_call_context", var.call1(("strix_llm_call_context",))?)?;
    m.add(
        "_http_reply",
        var.call(
            ("strix_llm_http_reply",),
            Some(&fields!(py,"default"=>py.None())),
        )?,
    )?;
    m.add("_sinks", PyList::empty(py))?;
    m.add("_litellm_logger", py.None())?;
    macro_rules! expose {($($name:ident),+ $(,)?)=>{$(m.add_function(wrap_pyfunction!($name,m)?)?;)+}}
    expose!(
        bind_call_context,
        reset_call_context,
        current_call_context,
        set_retry_attempt,
        record_upstream_provider,
        _record_http_reply,
        observe_http_client,
        register_sink,
        unregister_sink,
        emit,
        _dispatch,
        install,
    );
    Ok(())
}
