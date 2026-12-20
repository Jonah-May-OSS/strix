//! One diagnostic event per SDK request. Keep initialization local to this
//! extension so importing the rest of strix.llm does not load provider SDKs.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyTuple},
};
mod observe;

type Obj<'p> = Bound<'p, PyAny>;
type Object = Py<PyAny>;

#[pyfunction]
fn close<'p>(model: &Obj<'p>) -> PyResult<Obj<'p>> {
    model.getattr("_inner")?.call_method0("close")
}

// Both SDK methods have the same signature. Bind positional and keyword
// parameters here so the wrapped provider always receives its expected shape.
macro_rules! request_method {
    ($name:ident, $stream:expr) => {
        #[pyfunction(signature=(
                            model, system_instructions, input, model_settings, tools, output_schema,
                            handoffs, tracing, *, previous_response_id, conversation_id, prompt
                        ))]
        #[allow(clippy::too_many_arguments)]
        fn $name<'p>(
            model: &Obj<'p>,
            system_instructions: &Obj<'p>,
            input: &Obj<'p>,
            model_settings: &Obj<'p>,
            tools: &Obj<'p>,
            output_schema: &Obj<'p>,
            handoffs: &Obj<'p>,
            tracing: &Obj<'p>,
            previous_response_id: &Obj<'p>,
            conversation_id: &Obj<'p>,
            prompt: &Obj<'p>,
        ) -> PyResult<Obj<'p>> {
            let py = model.py();
            let args = PyTuple::new(
                py,
                [
                    system_instructions,
                    input,
                    model_settings,
                    tools,
                    output_schema,
                    handoffs,
                    tracing,
                ],
            )?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("previous_response_id", previous_response_id)?;
            kwargs.set_item("conversation_id", conversation_id)?;
            kwargs.set_item("prompt", prompt)?;
            observe::request(model, args, kwargs, $stream)
        }
    };
}
request_method!(get_response, observe::Mode::LoggedResponse);
request_method!(stream_response, observe::Mode::LoggedStream);
request_method!(single_response, observe::Mode::Direct);
request_method!(single_stream, observe::Mode::Replay);

#[pyfunction]
fn init_single(model: &Obj<'_>, inner: &Obj<'_>) -> PyResult<()> {
    model.setattr("_inner", inner)
}

#[pyfunction]
fn get_retry_advice<'p>(model: &Obj<'p>, request: &Obj<'p>) -> PyResult<Obj<'p>> {
    model
        .getattr("_inner")?
        .call_method1("get_retry_advice", (request,))
}

fn single_model<'p>(m: &Bound<'p, PyModule>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let model = m.getattr("Model")?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.config.models")?;
    attrs.set_item(
        "__doc__",
        "Expose a non-streaming gateway response as one completed SDK event.",
    )?;
    let bind = py.import("functools")?.getattr("partialmethod")?;
    for (name, callback) in [
        ("__init__", wrap_pyfunction!(init_single, m)?),
        ("get_response", wrap_pyfunction!(single_response, m)?),
        ("stream_response", wrap_pyfunction!(single_stream, m)?),
        ("get_retry_advice", wrap_pyfunction!(get_retry_advice, m)?),
        ("close", wrap_pyfunction!(close, m)?),
    ] {
        attrs.set_item(name, bind.call1((callback,))?)?;
    }
    model
        .get_type()
        .call1(("_NonStreamingModel", (&model,), attrs))
}

fn model_class<'p>(
    m: &Bound<'p, PyModule>,
    diagnostics: &Bound<'p, PyModule>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let model = py.import("agents.models.interface")?.getattr("Model")?;
    m.add("Model", &model)?;
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.llm.request_log")?;
    attrs.set_item(
        "__doc__",
        "Record provider attempts, optionally only calls abandoned before completion.",
    )?;
    let method = py.import("functools")?.getattr("partialmethod")?;
    for callback in [
        wrap_pyfunction!(close, m)?,
        wrap_pyfunction!(get_response, m)?,
        wrap_pyfunction!(stream_response, m)?,
    ] {
        attrs.set_item(callback.getattr("__name__")?, method.call1((&callback,))?)?;
    }
    let bases = (diagnostics.getattr("_LoggingModel")?, &model);
    model
        .get_type()
        .call1(("RequestLoggingModel", bases, attrs))
}

#[pymodule(gil_used = true)]
fn request_log(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let diagnostics = py.import("strix.telemetry.diagnostics")?;
    m.add("diagnostics", &diagnostics)?;
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", ("strix.llm.request_log",))?,
    )?;
    m.add(
        "local_policy",
        py.import("strix.utils.local_policy")?
            .getattr("local_policy")?,
    )?;
    m.add(
        "ResponseCompletedEvent",
        py.import("openai.types.responses")?
            .getattr("ResponseCompletedEvent")?,
    )?;
    // dataclasses resolves annotations through the defining module during import.
    let modules = py.import("sys")?.getattr("modules")?;
    let name = "strix.llm.request_log";
    let register = !modules.contains(name)?;
    if register {
        modules.set_item(name, m)?;
    }
    let initialized = diagnostics.call_method0("_init_request_records");
    if register {
        modules.del_item(name)?;
    }
    initialized?;
    for name in [
        "Outcome",
        "Route",
        "LlmCallContext",
        "LlmRequestEvent",
        "LlmRequestSink",
        "HttpReply",
        "_OpenAiRequest",
        "ERROR_MESSAGE_MAX_CHARS",
        "clean_error_message",
        "request_id_from_headers",
        "request_id_from_text",
        "request_id_from_reply",
        "headers_from_response",
        "bound_details",
        "merge_details",
        "json_text",
        "json_size",
        "api_host",
        "_openai_finish_reason",
        "_log_line_sink",
        "bind_call_context",
        "reset_call_context",
        "current_call_context",
        "set_retry_attempt",
        "_http_reply",
        "record_upstream_provider",
        "observe_http_client",
        "register_sink",
        "unregister_sink",
        "emit",
        "install",
        "_dispatch",
        "record_http_reply",
        "_header_plan",
        "_detail_policy",
        "_reset_http_reply",
        "_is_abandonment",
        "FINISH_REASON_MAX_CHARS",
        "event_from_litellm",
        "failure_text",
        "_build_litellm_logger",
    ] {
        m.add(name, diagnostics.getattr(name)?)?;
    }
    m.add("_DEFAULT_CALL_CONTEXT", m.call_method0("LlmCallContext")?)?;
    m.add("CANCEL_REASON_PREFIX", "strix:")?;
    m.add("RequestLoggingModel", model_class(m, &diagnostics)?)?;
    m.add("_NonStreamingModel", single_model(m)?)?;
    m.add(
        "__all__",
        PyList::new(
            py,
            [
                "ERROR_MESSAGE_MAX_CHARS",
                "LlmCallContext",
                "LlmRequestEvent",
                "LlmRequestSink",
                "RequestLoggingModel",
                "api_host",
                "bind_call_context",
                "bound_details",
                "clean_error_message",
                "current_call_context",
                "emit",
                "event_from_litellm",
                "failure_text",
                "headers_from_response",
                "install",
                "json_size",
                "json_text",
                "merge_details",
                "register_sink",
                "request_id_from_headers",
                "request_id_from_reply",
                "request_id_from_text",
                "reset_call_context",
                "set_retry_attempt",
                "unregister_sink",
            ],
        )?,
    )
}
