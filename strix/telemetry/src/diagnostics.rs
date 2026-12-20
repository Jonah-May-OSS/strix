//! Request metadata only. The policy worker sees header names and anonymous
//! shapes, never header values or free-form detail keys and values.
use super::*;
use pyo3::exceptions::{PyException, PyOSError, PyOverflowError, PyRecursionError, PyValueError};
use pyo3::types::{PyBool, PyFloat, PyInt, PyString, PyTuple, PyType};
mod attempt;
mod callback;
mod cost;
mod details;
mod dispatch;
mod errors;
mod hooks;
mod openrouter;
mod provider;
mod records;
mod response;
mod sdk;
use callback::{_count, event_from_litellm};
use errors::{_exception_headers, _openai_error_fields, _openai_error_headers};
use provider::classify_provider_failure;
use response::{
    _litellm_cost, _litellm_finish_reason, _litellm_hidden_details, _litellm_response_details,
    _openai_finish_reason,
};
use sdk::{_openai_event, _openai_request, _stream_response, failure_text};

const MESSAGE_LIMIT: usize = 2000;
const FINISH_LIMIT: usize = 128;
const REQUEST_ID: &str = r#"["']?request_id["']?\s*[:=]\s*["']?(req_[A-Za-z0-9_-]+)"#;

fn log_module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.llm.request_log")
}
fn cut<'p>(v: &Obj<'p>, width: usize) -> PyResult<Obj<'p>> {
    if v.len()? <= width {
        return Ok(v.clone());
    }
    v.get_item(pyo3::types::PySlice::new(v.py(), 0, width as isize, 1))
}
fn none(py: Python<'_>) -> Obj<'_> {
    py.None().into_bound(py)
}
fn optional<'p>(v: &Obj<'p>, key: &str) -> PyResult<Obj<'p>> {
    v.py()
        .import("builtins")?
        .call_method1("getattr", (v, key, v.py().None()))
}
fn numeric(v: &Obj<'_>) -> bool {
    v.is_instance_of::<PyInt>() || v.is_instance_of::<PyFloat>()
}

#[pyfunction]
fn clean_error_message<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let message = exc.str()?.call_method0("strip")?;
    if !message.is_truthy()? {
        return exc.get_type().getattr("__name__");
    }
    if message.len()? > MESSAGE_LIMIT {
        return cut(&message, MESSAGE_LIMIT - 1)?.call_method1("__add__", ("…",));
    }
    Ok(message)
}

fn response_fields<'p>(headers: &Obj<'p>) -> PyResult<(Obj<'p>, Bound<'p, PyList>)> {
    let py = headers.py();
    let values = PyList::empty(py);
    let keys = PyList::empty(py);
    if !headers.is_truthy()? {
        return Ok((none(py), values));
    }
    for entry in headers.call_method0("items")?.try_iter()? {
        let pair = entry?;
        let value = pair.get_item(1)?;
        let string = value.is_instance_of::<PyString>();
        if value.is_instance_of::<PyBool>() || !(string || numeric(&value)) {
            continue;
        }
        let text = value.str()?.call_method0("strip")?;
        if text.is_truthy()? {
            keys.append((pair.get_item(0)?.str()?, string))?;
            values.append(text)?;
        }
    }
    match log_module(py)?.call_method1("_header_plan", (keys.to_tuple(),)) {
        Ok(plan) => Ok((plan, values)),
        Err(e) if e.is_instance_of::<PyOSError>(py) => Ok((none(py), PyList::empty(py))),
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn request_id_from_headers<'p>(headers: &Obj<'p>) -> PyResult<Obj<'p>> {
    let (plan, values) = response_fields(headers)?;
    if plan.is_none() {
        return Ok(none(headers.py()));
    }
    let i = plan.call_method1("get", ("request",))?;
    if i.is_none() {
        return Ok(i);
    }
    values.get_item(i.extract()?)
}

#[pyfunction]
fn headers_from_response<'p>(headers: &Obj<'p>) -> PyResult<Option<Dict<'p>>> {
    let (plan, values) = response_fields(headers)?;
    if !plan.is_truthy()? {
        return Ok(None);
    }
    let out = PyDict::new(headers.py());
    for field in plan.get_item("fields")?.try_iter()? {
        let field = field?;
        let value = values.get_item(field.get_item(1)?.extract()?)?;
        out.set_item(
            field.get_item(0)?,
            cut(&value, plan.get_item("width")?.extract()?)?,
        )?;
    }
    Ok((!out.is_empty()).then_some(out))
}

#[pyfunction]
fn request_id_from_text<'p>(text: &Obj<'p>) -> PyResult<Obj<'p>> {
    if !text.is_truthy()? {
        return Ok(none(text.py()));
    }
    let matched = text
        .py()
        .import("re")?
        .call_method1("search", (REQUEST_ID, text))?;
    if matched.is_none() {
        Ok(matched)
    } else {
        matched.call_method1("group", (1,))
    }
}

#[pyfunction(signature=(headers,text=None))]
fn request_id_from_reply<'p>(headers: &Obj<'p>, text: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    let id = request_id_from_headers(headers)?;
    if id.is_truthy()? {
        return Ok(id);
    }
    match text {
        Some(t) => request_id_from_text(t),
        None => Ok(id),
    }
}

#[pyfunction]
fn json_text<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = value.py();
    if value.is_none() || value.is_instance_of::<PyString>() {
        return Ok(value.clone());
    }
    let result = (|| {
        if value.is_instance_of::<PyBytes>() {
            return value.call_method1("decode", ("utf-8", "replace"));
        }
        if value.is_instance(&py.import("pydantic")?.getattr("BaseModel")?)? {
            return value.call_method(
                "model_dump_json",
                (),
                Some(&fields!(py,"exclude_none"=>true)),
            );
        }
        py.import("json")?.call_method("dumps",(value,),Some(&fields!(py,"default"=>py.get_type::<PyString>(),"ensure_ascii"=>false,"separators"=>(",",":"))))
    })();
    match result {
        Err(e) if e.is_instance_of::<PyException>(py) => Ok(none(py)),
        other => other,
    }
}

#[pyfunction]
fn json_size(value: &Obj<'_>) -> PyResult<Option<usize>> {
    let raw = json_text(value)?;
    if raw.is_none() {
        return Ok(None);
    }
    Ok(Some(raw.call_method0("encode")?.len()?))
}

#[pyfunction]
fn api_host<'p>(url: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = url.py();
    if !url.is_instance_of::<PyString>() || !url.call_method0("strip")?.is_truthy()? {
        return Ok(none(py));
    }
    let address = if url.contains("://")? {
        url.clone()
    } else {
        PyString::new(py, "//").call_method1("__add__", (url,))?
    };
    match py
        .import("urllib.parse")?
        .call_method1("urlsplit", (address,))
        .and_then(|u| u.getattr("hostname"))
    {
        Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(none(py)),
        Ok(v) if !v.is_truthy()? => Ok(none(py)),
        other => other,
    }
}

#[pyfunction]
fn _int_or_none<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    if value.is_instance_of::<PyInt>() && !value.is_instance_of::<PyBool>() {
        return Ok(value.clone());
    }
    if value.is_instance_of::<PyFloat>() && value.call_method0("is_integer")?.is_truthy()? {
        return value.call_method0("__int__");
    }
    Ok(none(value.py()))
}

#[pyfunction]
fn _float_or_none(value: &Obj<'_>) -> PyResult<Option<f64>> {
    if numeric(value) && !value.is_instance_of::<PyBool>() {
        Ok(Some(value.extract()?))
    } else {
        Ok(None)
    }
}
#[pyfunction]
fn _str_or_none<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    if value.is_instance_of::<PyString>() && value.is_truthy()? {
        Ok(value.clone())
    } else {
        Ok(none(value.py()))
    }
}
#[pyfunction]
fn _finish_reason<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    if value.is_instance_of::<PyString>() && value.is_truthy()? {
        cut(value, FINISH_LIMIT)
    } else {
        Ok(none(value.py()))
    }
}

fn usage<'p>(response: &Obj<'p>, lite: bool) -> PyResult<Dict<'p>> {
    let py = response.py();
    let usage = if lite {
        optional(response, "usage")?
    } else {
        response.getattr("usage")?
    };
    if usage.is_none() && lite {
        return Ok(PyDict::new(py));
    }
    let (input, output, details) = if lite {
        (
            "prompt_tokens",
            "completion_tokens",
            "prompt_tokens_details",
        )
    } else {
        ("input_tokens", "output_tokens", "input_tokens_details")
    };
    let read = |key: &str| {
        if lite {
            optional(&usage, key)
        } else {
            usage.getattr(key)
        }
    };
    let detail = read(details)?;
    let mut cached = if detail.is_truthy()? {
        _int_or_none(&optional(&detail, "cached_tokens")?)?
    } else {
        none(py)
    };
    if lite && cached.is_none() {
        cached = _int_or_none(&read("cache_read_input_tokens")?)?;
    }
    Ok(
        fields!(py,"input_tokens"=>_int_or_none(&read(input)?)?,"output_tokens"=>_int_or_none(&read(output)?)?,"cached_input_tokens"=>cached,"total_tokens"=>_int_or_none(&read("total_tokens")?)?),
    )
}
#[pyfunction]
fn _litellm_usage<'p>(response: &Obj<'p>) -> PyResult<Dict<'p>> {
    usage(response, true)
}
#[pyfunction]
fn _openai_usage<'p>(response: &Obj<'p>) -> PyResult<Dict<'p>> {
    usage(response, false)
}

#[pyfunction]
fn _log_line_sink(event: &Obj<'_>) -> PyResult<()> {
    let py = event.py();
    let details = event.getattr("details")?;
    let outcome = event.getattr("outcome")?;
    let level = if outcome.eq("success")? {
        "DEBUG"
    } else {
        "WARNING"
    };
    let args = PyList::empty(py);
    args.append(py.import("logging")?.getattr(level)?)?;
    args.append(concat!(
        "llm_request route=%s provider=%s upstream=%s upstream_error=%s model=%s host=%s ",
        "outcome=%s status=%s request_id=%s response_id=%s stream=%s duration_ms=%d ttft_ms=%s ",
        "req_bytes=%s res_bytes=%s finish=%s in=%s out=%s cached=%s cost=%s agent=%s attempt=%d%s"
    ))?;
    // Explicit allowlist: never interpolate the raw request, headers or full details.
    for key in [
        "route",
        "provider",
        "upstream_provider",
        "upstream_error_type",
        "model",
        "api_host",
        "outcome",
        "status_code",
        "provider_request_id",
        "response_id",
        "streaming",
        "duration_ms",
        "time_to_first_token_ms",
        "request_bytes",
        "response_bytes",
        "finish_reason",
        "input_tokens",
        "output_tokens",
        "cached_input_tokens",
        "cost_usd",
        "agent_id",
        "retry_attempt",
    ] {
        let item = if key.starts_with("upstream_") {
            if details.is_truthy()? {
                details.call_method1("get", (key,))?
            } else {
                none(py)
            }
        } else {
            event.getattr(key)?
        };
        match key {
            "streaming" => args.append(if item.is_truthy()? { "1" } else { "0" })?,
            "cost_usd" if !item.is_none() => {
                args.append(item.call_method1("__format__", (".6f",))?)?
            }
            "route" | "model" | "outcome" | "duration_ms" | "retry_attempt" => args.append(item)?,
            _ if item.is_none() || item.is_instance_of::<PyString>() && !item.is_truthy()? => {
                args.append("-")?
            }
            _ => args.append(item)?,
        }
    }
    if outcome.eq("error")? {
        args.append(format!(
            " error={}: {}",
            event.getattr("error_type")?,
            event.getattr("error_message")?
        ))?;
    } else {
        args.append("")?;
    }
    log_module(py)?
        .getattr("logger")?
        .call_method1("log", args.to_tuple())?;
    Ok(())
}

// Both providers share task attribution and the same privacy boundary.
fn finish_event<'p>(
    event: &Dict<'p>,
    parts: &Bound<'p, PyList>,
    reply: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let module = log_module(event.py())?;
    let context = module.call_method0("current_call_context")?;
    for key in ["agent_id", "agent_name", "retry_attempt"] {
        event.set_item(key, context.getattr(key)?)?;
    }
    if !reply.is_none() {
        for key in ["upstream_provider", "upstream_error_type"] {
            parts.append((key, reply.getattr(key)?))?;
        }
    }
    event.set_item("details", details::merge_details(&parts.to_tuple())?)?;
    module.getattr("LlmRequestEvent")?.call((), Some(event))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<attempt::Attempt>()?;
    m.add_function(wrap_pyfunction!(sdk::_response_usage, m)?)?;
    m.add_function(wrap_pyfunction!(sdk::_completed_stream_event, m)?)?;
    m.add_function(wrap_pyfunction!(attempt::_completed_metadata, m)?)?;
    cost::register(m)?;
    m.add_function(wrap_pyfunction!(errors::search_configuration_error, m)?)?;
    m.add_function(wrap_pyfunction!(errors::provider_error_result, m)?)?;
    m.add_function(wrap_pyfunction!(
        openrouter::install_openrouter_stream_cost_capture,
        m
    )?)?;
    dispatch::register(m)?;
    hooks::register(m)?;
    records::register(m)?;
    m.add("ERROR_MESSAGE_MAX_CHARS", MESSAGE_LIMIT)?;
    m.add("FINISH_REASON_MAX_CHARS", FINISH_LIMIT)?;
    macro_rules! add{($($f:ident),+)=>{$(m.add_function(wrap_pyfunction!($f,m)?)?;)+}}
    add!(
        event_from_litellm,
        _stream_response,
        _openai_request,
        _openai_event,
        failure_text,
        classify_provider_failure,
        _litellm_cost,
        _litellm_response_details,
        _litellm_hidden_details,
        _litellm_finish_reason,
        _openai_finish_reason,
        clean_error_message,
        request_id_from_headers,
        request_id_from_text,
        request_id_from_reply,
        headers_from_response,
        json_text,
        json_size,
        api_host,
        _int_or_none,
        _float_or_none,
        _str_or_none,
        _finish_reason,
        _litellm_usage,
        _openai_usage,
        _log_line_sink
    );
    m.add_function(wrap_pyfunction!(details::bound_details, m)?)?;
    m.add_function(wrap_pyfunction!(details::merge_details, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_request_identifiers() -> PyResult<()> {
        Python::attach(|py| {
            for (raw, expected) in [
                (
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"Output blocked by content filtering policy"},"request_id":"req_011CVBodyOnly00"}"#,
                    "req_011CVBodyOnly00",
                ),
                ("request_id=req_abcdef", "req_abcdef"),
            ] {
                assert!(request_id_from_text(&PyString::new(py, raw))?.eq(expected)?);
            }
            assert!(request_id_from_text(&PyString::new(py, "no id here"))?.is_none());
            assert!(request_id_from_text(&none(py))?.is_none());
            Ok(())
        })
    }

    #[test]
    fn host_omits_credentials_path_and_query() -> PyResult<()> {
        Python::attach(|py| {
            for url in [
                "https://gw.corp.example/v1?key=abc",
                "gw.corp.example:8443/v1",
                "https://user:secret@gw.corp.example/a",
            ] {
                assert!(api_host(&PyString::new(py, url))?.eq("gw.corp.example")?);
            }
            assert!(api_host(&PyString::new(py, ""))?.is_none());
            assert!(api_host(&none(py))?.is_none());
            Ok(())
        })
    }

    #[test]
    fn bounded_errors_preserve_text() -> PyResult<()> {
        Python::attach(|py| {
            let error = py.get_type::<pyo3::exceptions::PyRuntimeError>();
            for input in ["x", "é"] {
                let msg = clean_error_message(&error.call1((input.repeat(5000),))?)?;
                assert_eq!(msg.len()?, MESSAGE_LIMIT);
                assert!(msg.call_method1("endswith", ("…",))?.is_truthy()?);
            }
            assert!(clean_error_message(&error.call1(("upstream 401",))?)?.eq("upstream 401")?);
            assert!(clean_error_message(&error.call1(("",))?)?.eq("RuntimeError")?);
            Ok(())
        })
    }

    #[test]
    fn cached_usage_accepts_zero_and_rejects_booleans() -> PyResult<()> {
        Python::attach(|py| {
            let ns = py.import("types")?.getattr("SimpleNamespace")?;
            let detail = ns.call((), Some(&fields!(py,"cached_tokens"=>0)))?;
            let stats=ns.call((),Some(&fields!(py,"prompt_tokens"=>12.0,"completion_tokens"=>false,"prompt_tokens_details"=>detail,"cache_read_input_tokens"=>8)))?;
            let response = ns.call((), Some(&fields!(py,"usage"=>stats)))?;
            let result = _litellm_usage(&response)?;
            assert!(result.as_any().get_item("output_tokens")?.is_none());
            assert!(result.as_any().get_item("input_tokens")?.eq(12)?);
            assert!(result.as_any().get_item("cached_input_tokens")?.eq(0)?);
            Ok(())
        })
    }
}
