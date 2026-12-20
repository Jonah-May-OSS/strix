//! Attribute charges and diagnostic labels without retaining raw replies.
use super::*;

fn best_effort(py: Python<'_>, result: PyResult<()>) -> PyResult<()> {
    match result {
        Err(err) if err.is_instance_of::<PyException>(py) => Ok(()),
        other => other,
    }
}

#[pyfunction]
fn register_cost_callback(py: Python<'_>) -> PyResult<()> {
    let sdk = py.import("litellm")?;
    let callback = py
        .import("strix.report.state")?
        .getattr("litellm_cost_callback")?;
    for name in ["success_callback", "_async_success_callback"] {
        let bucket = optional(&sdk, name)?;
        if let Ok(items) = bucket.cast::<PyList>() {
            if !items.contains(&callback)? {
                items.append(&callback)?;
            }
        }
    }
    Ok(())
}

#[pyfunction]
fn litellm_provider(py: Python<'_>, model_name: &str) -> PyResult<Option<String>> {
    let label = || -> PyResult<String> {
        let result = py
            .import("litellm")?
            .call_method1("get_llm_provider", (model_name,))?;
        Ok(result.get_item(1)?.str()?.to_string())
    };
    match label() {
        Ok(name) => Ok(Some(name)),
        Err(err) if err.is_instance_of::<PyException>(py) => Ok(None),
        Err(err) => Err(err),
    }
}

#[pyfunction]
pub(super) fn openrouter_chunk(chunk: &Dict<'_>) -> PyResult<()> {
    let provider = chunk.call_method1("get", ("provider",))?;
    let error = chunk.call_method1("get", ("error",))?;
    log_module(chunk.py())?.call_method1(
        "record_upstream_provider",
        (provider, records::_openrouter_error_type(&error)?),
    )?;
    Ok(())
}

#[pyfunction]
pub(super) fn stream_charge(chunk: &Dict<'_>, stream: &Obj<'_>) -> PyResult<()> {
    let usage = chunk.call_method1("get", ("usage",))?;
    if usage.is_truthy()? {
        let mut id = chunk.call_method1("get", ("id",))?;
        if !id.is_truthy()? {
            id = optional(stream, "id")?;
        }
        let provider = chunk.call_method1("get", ("provider",))?;
        chunk
            .py()
            .import("strix.report.state")?
            .call_method1("record_openrouter_provider", (provider, usage, id))?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn openrouter_failure(message: &Obj<'_>) -> PyResult<()> {
    let py = message.py();
    let record = || -> PyResult<()> {
        let error = py
            .import("json")?
            .call_method1("loads", (message,))?
            .get_item("error")?;
        let provider = error
            .get_item("metadata")?
            .call_method1("get", ("provider_name",))?;
        log_module(py)?.call_method1(
            "record_upstream_provider",
            (provider, records::_openrouter_error_type(&error)?),
        )?;
        Ok(())
    };
    best_effort(py, record())
}

#[pyfunction]
pub(super) fn response_charge(response: &Obj<'_>) -> PyResult<()> {
    let py = response.py();
    let record = || -> PyResult<()> {
        let body = response.call_method0("json")?;
        let provider = body.call_method1("get", ("provider",))?;
        log_module(py)?.call_method1("record_upstream_provider", (&provider,))?;
        let usage = body.call_method1("get", ("usage",))?;
        if usage.is_truthy()? {
            py.import("strix.report.state")?
                .call_method1("record_openrouter_provider", (provider, usage))?;
        }
        Ok(())
    };
    best_effort(py, record())
}

#[pyfunction]
fn final_output_preview<'p>(result: &Obj<'p>) -> PyResult<Obj<'p>> {
    let output = optional(result, "final_output")?;
    if output.is_none() {
        return Ok(PyString::new(result.py(), "<none>").into_any());
    }
    let text = output
        .str()?
        .call_method1("replace", ("\n", " "))?
        .call_method0("strip")?;
    if !text.is_truthy()? {
        return Ok(PyString::new(result.py(), "<empty>").into_any());
    }
    cut(&text, 300)
}

/// Defer the optional Docker dependency until shutdown.
#[pyfunction]
fn teardown_sandbox_errors(py: Python<'_>) -> PyResult<(Obj<'_>, Obj<'_>)> {
    Ok((
        py.import("agents.sandbox.errors")?
            .getattr("ExecTransportError")?,
        py.import("docker.errors")?.getattr("NotFound")?,
    ))
}

#[pyfunction]
fn model_error_status_code<'p>(exc: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let value = optional(exc, "status_code")?;
    Ok(value.is_instance_of::<PyInt>().then_some(value))
}

#[pyfunction]
fn structured_provider_refusal(result: &Obj<'_>) -> PyResult<Option<String>> {
    let items = optional(result, "new_items")?;
    if !items.is_truthy()? {
        return Ok(None);
    }
    for item in items.try_iter()? {
        let raw = optional(&item?, "raw_item")?;
        let parts = optional(&raw, "content")?;
        if !parts.is_truthy()? {
            continue;
        }
        for part in parts.try_iter()? {
            let part = part?;
            if !optional(&part, "type")?.eq("refusal")? {
                continue;
            }
            let reason = optional(&part, "refusal")?;
            if reason.is_instance_of::<PyString>() {
                let text = reason.call_method0("strip")?;
                if text.is_truthy()? {
                    return text.extract().map(Some);
                }
            }
            return Ok(Some("The model provider refused this request.".into()));
        }
    }
    Ok(None)
}

#[pyfunction(signature=(agent_id,result,attempt,limit,*,interactive,silent_yield))]
fn log_recovery(
    agent_id: &str,
    result: &Obj<'_>,
    attempt: i64,
    limit: i64,
    interactive: bool,
    silent_yield: bool,
) -> PyResult<()> {
    let logger = result
        .py()
        .import("strix.core.execution")?
        .getattr("logger")?;
    if silent_yield {
        logger.call_method1("warning",("agent %s called wait_for_user without saying anything to the user; sending it back to reply (%d/%d)",agent_id,attempt,limit))?;
    } else {
        logger.call_method1("warning",("agent %s ended a turn without a lifecycle tool call (interactive=%s); forcing tool continuation (%d/%d): %s",agent_id,interactive,attempt,limit,final_output_preview(result)?))?;
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(register_cost_callback, m)?)?;
    m.add_function(wrap_pyfunction!(litellm_provider, m)?)?;
    m.add_function(wrap_pyfunction!(openrouter_chunk, m)?)?;
    m.add_function(wrap_pyfunction!(stream_charge, m)?)?;
    m.add_function(wrap_pyfunction!(openrouter_failure, m)?)?;
    m.add_function(wrap_pyfunction!(response_charge, m)?)?;
    m.add_function(wrap_pyfunction!(teardown_sandbox_errors, m)?)?;
    m.add_function(wrap_pyfunction!(model_error_status_code, m)?)?;
    m.add_function(wrap_pyfunction!(structured_provider_refusal, m)?)?;
    m.add_function(wrap_pyfunction!(log_recovery, m)?)?;
    m.add_function(wrap_pyfunction!(final_output_preview, m)?)
}

#[test]
fn unexpected_reply_shapes_do_not_break_logging() -> PyResult<()> {
    Python::attach(|py| {
        openrouter_failure(&PyString::new(py, "not JSON"))?;
        response_charge(&none(py))?;
        let record = py.import("types")?.call_method0("SimpleNamespace")?;
        assert!(final_output_preview(&record)?.eq("<none>")?);
        record.setattr("final_output", " \n ")?;
        assert!(final_output_preview(&record)?.eq("<empty>")?);
        record.setattr("final_output", "🦉".repeat(320))?;
        assert_eq!(final_output_preview(&record)?.len()?, 300);
        Ok(())
    })
}

#[test]
fn structured_refusals_use_the_first_reason_or_a_safe_default() -> PyResult<()> {
    Python::attach(|py| {
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let result = ns.call0()?;
        assert_eq!(structured_provider_refusal(&result)?, None);
        let item = ns.call0()?;
        let raw = ns.call0()?;
        let part = ns.call0()?;
        result.setattr("new_items", (&item,))?;
        item.setattr("raw_item", &raw)?;
        raw.setattr("content", (&part,))?;
        part.setattr("type", "refusal")?;
        part.setattr("refusal", "  ")?;
        assert_eq!(
            structured_provider_refusal(&result)?.as_deref(),
            Some("The model provider refused this request.")
        );
        part.setattr("refusal", " denied ")?;
        assert_eq!(
            structured_provider_refusal(&result)?.as_deref(),
            Some("denied")
        );
        part.setattr("status_code", "400")?;
        assert!(model_error_status_code(&part)?.is_none());
        Ok(())
    })
}
