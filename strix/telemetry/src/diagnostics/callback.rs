//! Normalize one LiteLLM callback into a request event. Keep the original
//! payload local: only its length belongs in the event.
use super::*;
use errors::mapping;
use pyo3::types::PyMapping;

fn get<'p>(obj: &Obj<'p>, key: &str) -> PyResult<Obj<'p>> {
    obj.call_method1("get", (key,))
}

fn object<'p>(value: Obj<'p>) -> PyResult<Obj<'p>> {
    let value = mapping(value)?;
    if value.is_truthy()? {
        Ok(value)
    } else {
        Ok(PyDict::new(value.py()).into_any())
    }
}

fn first_string<'p>(fields: &[(&Obj<'p>, &str)]) -> PyResult<Obj<'p>> {
    for (source, key) in fields {
        let value = _str_or_none(&get(source, key)?)?;
        if !value.is_none() {
            return Ok(value);
        }
    }
    Ok(none(fields[0].0.py()))
}

pub(super) fn _count(value: &Obj<'_>) -> PyResult<Option<usize>> {
    let abc = value.py().import("collections.abc")?;
    if value.is_instance(&abc.getattr("Sequence")?)?
        || value.is_instance(&abc.getattr("Mapping")?)?
    {
        return Ok(Some(value.len()?));
    }
    Ok(None)
}

fn request_size(kwargs: &Obj<'_>, params: &Obj<'_>) -> PyResult<Option<usize>> {
    let extra = object(get(kwargs, "additional_args")?)?;
    let payload = get(&extra, "complete_input_dict")?;
    if (payload.is_instance_of::<PyString>()
        || payload.is_instance_of::<PyBytes>()
        || mapping(payload.clone())?.is_truthy()?)
        && payload.is_truthy()?
    {
        return json_size(&payload);
    }
    let body = fields!(kwargs.py(),"model"=>get(kwargs,"model")?);
    let messages = get(kwargs, "messages")?;
    if !messages.is_none() {
        body.set_item("messages", messages)?;
    }
    body.call_method1("update", (params,))?;
    json_size(&body)
}

fn request_summary<'p>(kwargs: &Obj<'p>, params: &Obj<'p>) -> PyResult<Dict<'p>> {
    let summary = PyDict::new(kwargs.py());
    summary.call_method1("update", (params,))?;
    if let Some(count) = _count(&get(kwargs, "messages")?)? {
        summary.set_item("message_count", count)?;
    }
    let mut tools = get(params, "tools")?;
    if !tools.is_truthy()? {
        tools = get(params, "functions")?;
    }
    if let Some(count) = _count(&tools)? {
        summary.set_item("tool_count", count)?;
    }
    Ok(summary)
}

fn timestamp<'p>(value: &Obj<'p>, fallback: &Obj<'p>) -> PyResult<Obj<'p>> {
    let module = value.py().import("datetime")?;
    let datetime = module.getattr("datetime")?;
    let utc = module.getattr("UTC")?;
    if value.is_instance(&datetime)? {
        if value.getattr("tzinfo")?.is_truthy()? {
            return Ok(value.clone());
        }
        return value.call_method("replace", (), Some(&fields!(value.py(),"tzinfo"=>utc)));
    }
    if numeric(value) {
        return datetime.call_method1("fromtimestamp", (value, utc));
    }
    Ok(fallback.clone())
}

fn elapsed(start: &Obj<'_>, end: &Obj<'_>) -> PyResult<u64> {
    let seconds = end
        .sub(start)?
        .call_method0("total_seconds")?
        .extract::<f64>()?;
    Ok((seconds * 1000.) as u64)
}

fn fallback_error<'p>(event: &Dict<'p>, info: &Obj<'p>, log: &Obj<'p>) -> PyResult<Dict<'p>> {
    let code = get(info, "error_code")?;
    let mut status = _int_or_none(&code)?;
    if status.is_none()
        && code.is_instance_of::<PyString>()
        && code.call_method0("isdigit")?.is_truthy()?
    {
        status = info.py().import("builtins")?.call_method1("int", (code,))?;
    }
    event.set_item("status_code", status)?;
    let mut kind = _str_or_none(&get(info, "error_class")?)?;
    if kind.is_none() {
        kind = PyString::new(info.py(), "Exception").into_any();
    }
    let raw = first_string(&[(info, "error_message"), (log, "error_str")])?;
    event.set_item("error_type", &kind)?;
    event.set_item(
        "error_message",
        if raw.is_none() {
            kind
        } else {
            cut(&raw, MESSAGE_LIMIT)?
        },
    )?;
    Ok(PyDict::new(info.py()))
}

#[pyfunction(signature=(kwargs,response,start_time,end_time,*,outcome))]
pub fn event_from_litellm<'p>(
    kwargs: &Obj<'p>,
    response: &Obj<'p>,
    start_time: &Obj<'p>,
    end_time: &Obj<'p>,
    outcome: &str,
) -> PyResult<Obj<'p>> {
    let py = kwargs.py();
    let module = log_module(py)?;
    let datetime = py.import("datetime")?;
    let now = datetime
        .getattr("datetime")?
        .call_method1("now", (datetime.getattr("UTC")?,))?;
    let start = timestamp(start_time, &now)?;
    let end = timestamp(end_time, &now)?;
    let log = object(get(kwargs, "standard_logging_object")?)?;
    let hidden = object(get(&log, "hidden_params")?)?;
    let params = object(get(kwargs, "litellm_params")?)?;
    let info = object(get(&log, "error_information")?)?;
    let options = object(get(kwargs, "optional_params")?)?;
    let provider = first_string(&[
        (kwargs, "custom_llm_provider"),
        (&log, "custom_llm_provider"),
        (&info, "llm_provider"),
        (&params, "custom_llm_provider"),
    ])?;
    let mut model = first_string(&[(kwargs, "model"), (&log, "model")])?;
    if model.is_none() {
        model = PyString::new(py, "unknown").into_any();
    }
    // The configured gateway takes priority over a provider default.
    let url = first_string(&[
        (&params, "api_base"),
        (&log, "api_base"),
        (&hidden, "api_base"),
    ])?;
    let streaming = get(kwargs, "stream")?.is_truthy()? || get(&log, "stream")?.is_truthy()?;
    let mut call_id = first_string(&[(kwargs, "litellm_call_id"), (&log, "litellm_call_id")])?;
    if call_id.is_none() {
        call_id = py.import("uuid")?.call_method0("uuid4")?.str()?.into_any();
    }
    let mut headers = mapping(get(&hidden, "additional_headers")?)?;
    if !headers.is_truthy()? {
        let fallback = object(optional(response, "_hidden_params")?)?;
        headers = mapping(get(&fallback, "additional_headers")?)?;
    }
    let event = fields!(py,"call_id"=>call_id,"route"=>"litellm","provider"=>provider,"model"=>model,
        "api_host"=>api_host(&url)?,"streaming"=>streaming,"outcome"=>outcome,
        "status_code"=>py.None(),"response_id"=>py.None(),"error_type"=>py.None(),"error_message"=>py.None(),
        "started_at"=>&start,"finished_at"=>&end,"duration_ms"=>elapsed(&start,&end)?,
        "request_bytes"=>request_size(kwargs,&options)?);
    if streaming {
        let first = get(kwargs, "completion_start_time")?;
        if !first.is_none() {
            event.set_item(
                "time_to_first_token_ms",
                elapsed(&start, &timestamp(&first, &start)?)?,
            )?;
        }
    }
    let parts = PyList::empty(py);
    parts.append(("request", request_summary(kwargs, &options)?))?;
    if outcome == "success" {
        event.set_item("status_code", 200)?;
        event.set_item("response_id", _str_or_none(&optional(response, "id")?)?)?;
        event.update(_litellm_usage(response)?.cast::<PyMapping>()?)?;
        event.set_item("cost_usd", _litellm_cost(kwargs, &hidden)?)?;
        event.set_item("response_bytes", json_size(response)?)?;
        event.set_item("finish_reason", _litellm_finish_reason(response)?)?;
        parts.append(("response", _litellm_response_details(response)?))?;
    } else {
        let exc = get(kwargs, "exception")?;
        let error = if exc.is_instance_of::<pyo3::exceptions::PyBaseException>() {
            errors::record_failure(&event, &exc, &mut headers)?
        } else {
            fallback_error(&event, &info, &log)?
        };
        let name = _str_or_none(&get(&info, "llm_provider")?)?;
        if !name.is_none() && !error.contains("llm_provider")? {
            error.set_item("llm_provider", name)?;
        }
        if !error.is_empty() {
            parts.append(("error", error))?;
        }
    }
    let message = event.get_item("error_message")?;
    event.set_item(
        "provider_request_id",
        request_id_from_reply(&headers, message.as_ref())?,
    )?;
    event.set_item("response_headers", headers_from_response(&headers)?)?;
    parts.append(("litellm", _litellm_hidden_details(&hidden, &log)?))?;
    let reply = module.getattr("_http_reply")?.call_method0("get")?;
    finish_event(&event, &parts, &reply)
}

#[test]
fn request_summary_counts_collections_without_copying_messages() -> PyResult<()> {
    Python::attach(|py| {
        let params = fields!(py,"tools"=>PyList::empty(py),"functions"=>vec!["first","second"]);
        let kwargs = fields!(py,"messages"=>vec!["private"]);
        let summary = request_summary(&kwargs, &params)?;
        assert!(!summary.contains("messages")? && !params.contains("message_count")?);
        assert!(summary.get_item("message_count")?.unwrap().eq(1)?);
        assert!(summary.get_item("tool_count")?.unwrap().eq(2)?);
        Ok(())
    })
}

#[test]
fn timestamp_handles_epoch_fallback_and_clock_skew() -> PyResult<()> {
    Python::attach(|py| {
        let number = py.import("builtins")?.getattr("float")?;
        let start = timestamp(&number.call1((10,))?, &none(py))?;
        let end = timestamp(&number.call1((10.25,))?, &start)?;
        assert_eq!(elapsed(&start, &end)?, 250);
        assert_eq!(elapsed(&end, &start)?, 0);
        assert!(timestamp(&none(py), &start)?.is(&start));
        Ok(())
    })
}
