//! OpenAI SDK response conversion and telemetry.
use super::*;

#[pyfunction(signature=(system_instructions,input,model_settings,tools,*,previous_response_id,conversation_id))]
pub fn _openai_request<'p>(
    system_instructions: &Obj<'p>,
    input: &Obj<'p>,
    model_settings: &Obj<'p>,
    tools: &Obj<'p>,
    previous_response_id: &Obj<'p>,
    conversation_id: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = input.py();
    let function = py.import("agents.tool")?.getattr("FunctionTool")?;
    let serialized = PyList::empty(py);
    for tool in tools.try_iter()? {
        let tool = tool?;
        let entry = fields!(py,"name"=>tool.getattr("name")?);
        if tool.is_instance(&function)? {
            entry.set_item("description", tool.getattr("description")?)?;
            entry.set_item("parameters", tool.getattr("params_json_schema")?)?;
        }
        serialized.append(entry)?;
    }
    let body = fields!(py,"instructions"=>system_instructions,"input"=>input,"tools"=>serialized);
    // Optional SDK settings may not be serializable. Keep measuring the rest.
    let details = PyDict::new(py);
    let settings = model_settings
        .call_method0("to_json_dict")
        .and_then(|values| details.call_method1("update", (values,)));
    if let Err(e) = settings {
        if !e.is_instance_of::<PyException>(py) {
            return Err(e);
        }
        details.clear();
    }
    for (key, value) in details.iter() {
        if !value.is_none() {
            body.set_item(key, value)?;
        }
    }
    let inputs = if input.is_instance_of::<PyString>() {
        Some(1)
    } else {
        _count(input)?
    };
    details.set_item("input_items", inputs)?;
    details.set_item("tool_count", tools.len()?)?;
    for (name, id) in [
        ("previous_response_id", previous_response_id),
        ("conversation_id", conversation_id),
    ] {
        if id.is_truthy()? {
            body.set_item(name, id)?;
        }
        details.set_item(name, id)?;
    }
    log_module(py)?.call_method1("_OpenAiRequest", (json_size(&body)?, details))
}

fn summary<'p>(response: &Obj<'p>, raw: &Obj<'p>, placeholder: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = response.py();
    if raw.is_instance(&py.import("pydantic")?.getattr("BaseModel")?)? {
        let exclude = pyo3::types::PySet::new(py, ["output", "instructions", "tools", "text"])?;
        let options = fields!(py,"exclude"=>exclude,"exclude_none"=>true);
        let dumped = raw.call_method("model_dump", (), Some(&options))?;
        if dumped.call_method1("get", ("id",))?.eq(placeholder)? {
            dumped.del_item("id")?;
        }
        return Ok(dumped);
    }
    if response.is_none() {
        return Ok(none(py));
    }
    Ok(fields!(py,"usage"=>response.getattr("usage")?,"output_items"=>response.getattr("output")?.len()?).into_any())
}

fn success<'p>(changes: &Dict<'p>, response: &Obj<'p>, raw: &Obj<'p>) -> PyResult<Obj<'p>> {
    let placeholder = response
        .py()
        .import("agents.models.fake_id")?
        .getattr("FAKE_RESPONSES_ID")?;
    let mut source = raw.clone();
    if !response.is_none() {
        changes.call_method1("update", (_openai_usage(response)?,))?;
        let id = response.getattr("response_id")?;
        if !id.eq(&placeholder)? {
            changes.set_item("response_id", _str_or_none(&id)?)?;
        }
        if raw.is_none() {
            source = response.getattr("output")?;
        }
    }
    changes.set_item("response_bytes", json_size(&source)?)?;
    summary(response, raw, &placeholder)
}

fn failure<'p>(changes: &Dict<'p>, exc: &Obj<'p>, reply: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = exc.py();
    let (mut status, id) = _openai_error_fields(exc)?;
    // A cancellation or parse error can follow a valid HTTP response.
    if status.is_none() {
        status = reply.getattr("status_code")?;
    }
    changes.set_item("outcome", "error")?;
    changes.set_item("status_code", &status)?;
    if id.is_truthy()? {
        changes.set_item("provider_request_id", id)?;
    }
    if let Some(headers) = headers_from_response(&_openai_error_headers(exc)?)? {
        if !headers.is_empty() {
            changes.set_item("response_headers", headers)?;
        }
    }
    let mut kind = exc.get_type().getattr("__name__")?;
    let message = if exc.is_instance(&py.import("asyncio")?.getattr("CancelledError")?)? {
        let args = exc.getattr("args")?;
        let prefix = "attempt cancelled before the reply was consumed";
        if args.is_truthy()? {
            let arg = args.get_item(0)?;
            let reason = arg.str()?;
            let marker = log_module(py)?.getattr("CANCEL_REASON_PREFIX")?;
            if reason.call_method1("startswith", (&marker,))?.is_truthy()? {
                let suffix = reason.call_method1("removeprefix", (marker,))?;
                if suffix.is_truthy()? {
                    kind = suffix;
                }
            }
            PyString::new(py, "{}: {}").call_method1("format", (prefix, arg))?
        } else {
            PyString::new(py, prefix).into_any()
        }
    } else if exc.is_instance_of::<pyo3::exceptions::PyGeneratorExit>() {
        PyString::new(py, "stream closed by the caller before it finished").into_any()
    } else {
        clean_error_message(exc)?
    };
    changes.set_item("error_type", kind)?;
    changes.set_item("error_message", message)?;
    let body = errors::error_body(exc)?;
    if !status.is_none() {
        changes.set_item("response_bytes", errors::body_size(exc, &body)?)?;
    }
    let details = errors::details_with_body(exc, &body)?;
    if details.is_empty() {
        Ok(none(py))
    } else {
        Ok(details.into_any())
    }
}

// Both conversions must preserve the same counts, including cached inputs
// and reasoning tokens. Only the Agents SDK tracks the request count.
fn usage_fields<'p>(raw: &Obj<'p>) -> PyResult<Dict<'p>> {
    let args = PyDict::new(raw.py());
    if !raw.is_none() {
        for key in [
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "input_tokens_details",
            "output_tokens_details",
        ] {
            args.set_item(key, raw.getattr(key)?)?;
        }
    }
    Ok(args)
}

#[pyfunction]
pub(super) fn _response_usage<'p>(usage: &Obj<'p>) -> PyResult<Obj<'p>> {
    if usage.is_none() {
        return Ok(usage.clone());
    }
    usage
        .py()
        .import("openai.types.responses.response_usage")?
        .call_method("ResponseUsage", (), Some(&usage_fields(usage)?))
}

#[pyfunction]
pub(super) fn _completed_stream_event<'p>(
    model_response: &Obj<'p>,
    model_name: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = model_response.py();
    let sdk = py.import("openai.types.responses")?;
    let mut id = model_response.getattr("response_id")?;
    if !id.is_truthy()? {
        id = py
            .import("agents.models.fake_id")?
            .getattr("FAKE_RESPONSES_ID")?;
    }
    let model = if model_name.is_truthy()? {
        model_name.str()?
    } else {
        PyString::new(py, "")
    };
    let output = py
        .get_type::<PyList>()
        .call1((model_response.getattr("output")?,))?;
    let args = fields!(py, "id"=>id, "created_at"=>py.import("time")?.call_method0("time")?,
        "model"=>model, "object"=>"response", "output"=>output, "tool_choice"=>"auto",
        "tools"=>PyList::empty(py), "parallel_tool_calls"=>false,
        "usage"=>_response_usage(&model_response.getattr("usage")?)?);
    let response = sdk.call_method("Response", (), Some(&args))?;
    let event =
        fields!(py, "response"=>response, "sequence_number"=>0, "type"=>"response.completed");
    sdk.call_method("ResponseCompletedEvent", (), Some(&event))
}

#[pyfunction]
pub fn _stream_response<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = response.py();
    let raw = response.getattr("usage")?;
    let args = usage_fields(&raw)?;
    if !raw.is_none() {
        args.set_item("requests", 1)?;
    }
    let usage = py
        .import("agents.usage")?
        .call_method("Usage", (), Some(&args))?;
    let fields = fields!(py,"output"=>PyList::empty(py),"usage"=>usage,"response_id"=>response.getattr("id")?);
    py.import("agents.items")?
        .call_method("ModelResponse", (), Some(&fields))
}

#[pyfunction]
pub fn _openai_event<'p>(
    source: &Obj<'p>,
    timing: &Dict<'p>,
    request: &Obj<'p>,
    reply: &Obj<'p>,
    response: &Obj<'p>,
    raw: &Obj<'p>,
    exc: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = source.py();
    let event = timing.copy()?;
    event.set_item("call_id", py.import("uuid")?.call_method0("uuid4")?.str()?)?;
    for (key, attribute) in [
        ("route", "_route"),
        ("provider", "_provider"),
        ("model", "_model_name"),
        ("api_host", "_host"),
    ] {
        event.set_item(key, source.getattr(attribute)?)?;
    }
    for key in ["response_id", "error_type", "error_message"] {
        event.set_item(key, py.None())?;
    }
    let headers = reply.getattr("headers")?;
    event.set_item(
        "provider_request_id",
        request_id_from_reply(&headers, None)?,
    )?;
    event.set_item("response_headers", headers_from_response(&headers)?)?;
    event.set_item("request_bytes", request.getattr("size")?)?;
    let parts = PyList::empty(py);
    parts.append(("request", request.getattr("details")?))?;
    if exc.is_none() {
        event.set_item("outcome", "success")?;
        let status = reply.getattr("status_code")?;
        if status.is_truthy()? {
            event.set_item("status_code", status)?;
        } else {
            event.set_item("status_code", 200)?;
        }
        parts.append(("response", success(&event, response, raw)?))?;
    } else {
        parts.append(("error", failure(&event, exc, reply)?))?;
    }
    finish_event(&event, &parts, reply)
}

#[pyfunction]
pub fn failure_text<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = exc.py();
    let mut text = exc.str()?.into_any();
    if !text.is_truthy()? {
        text = exc.get_type().getattr("__name__")?;
    }
    let mut id = none(py);
    if exc.is_instance(&py.import("openai")?.getattr("APIError")?)? {
        id = _openai_error_fields(exc)?.1;
    }
    if !id.is_truthy()? {
        id = request_id_from_reply(&_exception_headers(exc)?, Some(&text))?;
    }
    if id.is_truthy()? && !text.contains(&id)? {
        return PyString::new(py, "{} [provider request id: {}]")
            .call_method1("format", (text, id));
    }
    Ok(text)
}
