//! Normalize SDK exceptions without transmitting exception bodies or headers.
use super::*;

pub(super) fn mapping<'p>(value: Obj<'p>) -> PyResult<Obj<'p>> {
    if value.is_instance(&value.py().import("collections.abc")?.getattr("Mapping")?)? {
        Ok(value)
    } else {
        Ok(none(value.py()))
    }
}

pub(super) fn error_body<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let raw = optional(exc, "body")?;
    if !raw.is_none() {
        return Ok(raw);
    }
    // Some adapters retain a JSON object only in the exception message.
    let message = optional(exc, "message")?;
    let text = if message.is_instance_of::<PyString>() {
        message
    } else {
        exc.str()?.into_any()
    };
    let start = text.call_method1("find", ("{",))?.extract::<isize>()?;
    let end = text.call_method1("rfind", ("}",))?.extract::<isize>()?;
    let py = exc.py();
    if start < 0 || end <= start {
        return Ok(none(py));
    }
    let fragment = text.get_item(pyo3::types::PySlice::new(py, start, end + 1, 1))?;
    match py.import("json")?.call_method1("loads", (fragment,)) {
        Ok(body) => mapping(body),
        Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(none(py)),
        Err(e) => Err(e),
    }
}

pub(super) fn details_with_body<'p>(exc: &Obj<'p>, body: &Obj<'p>) -> PyResult<Dict<'p>> {
    let fields = PyDict::new(exc.py());
    if !body.is_none() {
        fields.set_item("body", body)?;
    }
    for key in [
        "code",
        "param",
        "type",
        "llm_provider",
        "max_retries",
        "num_retries",
    ] {
        let v = optional(exc, key)?;
        if v.is_instance_of::<PyString>()
            || (v.is_instance_of::<PyInt>() && !v.is_instance_of::<PyBool>())
        {
            fields.set_item(key, v)?;
        }
    }
    Ok(fields)
}

pub(super) fn _exception_headers<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let mut first = none(exc.py());
    if exc.is_none() {
        return Ok(first);
    }
    for raw in [
        optional(exc, "litellm_response_headers")?,
        optional(exc, "headers")?,
        optional(&optional(exc, "response")?, "headers")?,
    ] {
        let headers = mapping(raw)?;
        if !headers.is_truthy()? {
            continue;
        }
        if request_id_from_headers(&headers)?.is_truthy()? {
            return Ok(headers);
        }
        if first.is_none() {
            first = headers;
        }
    }
    Ok(first)
}

fn sdk_error(exc: &Obj<'_>, name: &str) -> PyResult<bool> {
    exc.is_instance(&exc.py().import("openai")?.getattr(name)?)
}

pub(super) fn body_size(exc: &Obj<'_>, body: &Obj<'_>) -> PyResult<Option<usize>> {
    if sdk_error(exc, "APIStatusError")? {
        // Streaming responses may raise on content access. Empty placeholder
        // responses from LiteLLM still have a usable body on the exception.
        let size = (|| -> PyResult<Option<usize>> {
            let content = exc.getattr("response")?.getattr("content")?;
            if content.is_truthy()? {
                Ok(Some(content.len()?))
            } else {
                Ok(None)
            }
        })();
        match size {
            Ok(Some(n)) => return Ok(Some(n)),
            Err(e) if !e.is_instance_of::<PyException>(exc.py()) => return Err(e),
            _ => (),
        }
    }
    json_size(body)
}

pub(super) fn _openai_error_headers<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = exc.py();
    if !sdk_error(exc, "APIStatusError")? {
        return Ok(none(py));
    }
    let headers = exc.getattr("response")?.getattr("headers")?;
    match headers
        .call_method0("items")
        .and_then(|items| py.import("builtins")?.call_method1("dict", (items,)))
    {
        Ok(dict) => Ok(dict),
        Err(e) if e.is_instance_of::<PyException>(py) => mapping(headers),
        Err(e) => Err(e),
    }
}

pub(super) fn _openai_error_fields<'p>(exc: &Obj<'p>) -> PyResult<(Obj<'p>, Obj<'p>)> {
    let mut status = none(exc.py());
    if sdk_error(exc, "APIStatusError")? {
        status = _int_or_none(&exc.getattr("status_code")?)?;
        let id = _str_or_none(&exc.getattr("request_id")?)?;
        if !id.is_none() {
            return Ok((status, id));
        }
    }
    Ok((
        status,
        request_id_from_reply(&_openai_error_headers(exc)?, Some(&exc.str()?.into_any()))?,
    ))
}

pub(super) fn record_failure<'p>(
    event: &Dict<'p>,
    exc: &Obj<'p>,
    headers: &mut Obj<'p>,
) -> PyResult<Dict<'p>> {
    if !headers.is_truthy()? {
        *headers = _exception_headers(exc)?;
    }
    // Adapter-generated status codes on transport failures aren't HTTP replies.
    let transport = sdk_error(exc, "APIError")?
        && !sdk_error(exc, "APIStatusError")?
        && !headers.is_truthy()?;
    let body = error_body(exc)?;
    if !transport {
        let status = _int_or_none(&optional(exc, "status_code")?)?;
        if !status.is_none() {
            event.set_item("status_code", status)?;
            event.set_item("response_bytes", body_size(exc, &body)?)?;
        }
    }
    event.set_item("error_type", exc.get_type().getattr("__name__")?)?;
    event.set_item("error_message", clean_error_message(exc)?)?;
    details_with_body(exc, &body)
}

#[test]
fn json_errors_respect_explicit_bodies_and_typed_metadata() -> PyResult<()> {
    Python::attach(|py| {
        let exc = py
            .import("builtins")?
            .call_method1("Exception", (r#"adapter: {"id":42} suffix"#,))?;
        exc.setattr("code", 0)?;
        exc.setattr("num_retries", true)?;
        let fields = details_with_body(&exc, &error_body(&exc)?)?;
        assert!(fields.get_item("body")?.unwrap().get_item("id")?.eq(42)?);
        assert!(fields.contains("code")? && !fields.contains("num_retries")?);
        exc.setattr("message", "broken {json}")?;
        assert!(error_body(&exc)?.is_none());
        exc.setattr("body", "")?;
        assert!(error_body(&exc)?.eq("")?);

        Ok(())
    })
}

fn failed<'p>(py: Python<'p>, message: &str) -> PyResult<Dict<'p>> {
    let result = PyDict::new(py);
    result.set_item("success", false)?;
    result.set_item("error", message)?;
    Ok(result)
}

#[pyfunction]
pub(super) fn search_configuration_error<'p>(py: Python<'p>, missing: &str) -> PyResult<Dict<'p>> {
    py.import("strix.tools.web_search.tool")?
        .getattr("logger")?
        .call_method1(
            "warning",
            ("web_search invoked without %s configured", missing),
        )?;
    failed(py,&format!("Web search is not configured for this scan (operator needs to set {missing}). Proceed without it"))
}

/// Neither the response body nor the exception text belongs in a user-facing
/// failure. Keep the original exception in the caller's logging context.
#[pyfunction]
pub(super) fn provider_error_result<'p>(
    logger: &Obj<'p>,
    tool: &str,
    rejected_hint: &str,
    exc: &Obj<'p>,
) -> PyResult<Dict<'p>> {
    let py = exc.py();
    let errors = py.import("requests.exceptions")?;
    let message = if exc.is_instance(&errors.getattr("Timeout")?)? {
        logger.call_method1("warning", ("%s timed out", tool))?;
        format!("{tool} timed out. Try again or narrow the request")
    } else if exc.is_instance(&errors.getattr("HTTPError")?)? {
        let status = optional(&optional(exc, "response")?, "status_code")?;
        logger.call_method1("exception", ("%s HTTP error status=%s", tool, &status))?;
        if status.is_instance_of::<PyInt>() && status.ge(400)? && status.lt(500)? {
            return failed(py, rejected_hint);
        }
        format!("{tool} service is unavailable. Try again later")
    } else if exc.is_instance(&errors.getattr("RequestException")?)? {
        logger.call_method1("exception", ("%s network error", tool))?;
        format!("{tool} network error. Try again later")
    } else if exc.is_instance_of::<pyo3::exceptions::PyKeyError>()
        || exc.is_instance_of::<pyo3::exceptions::PyIndexError>()
        || exc.is_instance_of::<PyValueError>()
    {
        logger.call_method1("exception", ("%s response shape unexpected", tool))?;
        format!("{tool} returned an unexpected response. Try again")
    } else {
        logger.call_method1("exception", ("%s failed", tool))?;
        format!("{tool} failed unexpectedly")
    };
    failed(py, &message)
}
