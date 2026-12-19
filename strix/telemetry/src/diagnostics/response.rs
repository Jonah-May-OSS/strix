use super::*;

#[pyfunction]
pub fn _litellm_cost(kwargs: &Obj<'_>, hidden: &Obj<'_>) -> PyResult<Option<f64>> {
    for source in [kwargs, hidden] {
        if let Some(value) = _float_or_none(&source.call_method1("get", ("response_cost",))?)? {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

#[pyfunction]
pub fn _litellm_hidden_details<'p>(hidden: &Obj<'p>, slo: &Obj<'p>) -> PyResult<Dict<'p>> {
    let output = PyDict::new(hidden.py());
    for pair in hidden.call_method0("items")?.try_iter()? {
        let pair = pair?;
        let key = pair.get_item(0)?;
        if !key.eq("additional_headers")? && !key.eq("api_base")? {
            output.set_item(key, pair.get_item(1)?)?;
        }
    }
    for key in ["cache_hit", "saved_cache_cost", "model_group", "model_id"] {
        if !output.contains(key)? {
            let value = slo.call_method1("get", (key,))?;
            if !value.is_none() {
                output.set_item(key, value)?;
            }
        }
    }
    Ok(output)
}

#[pyfunction]
pub fn _litellm_response_details<'p>(response: &Obj<'p>) -> PyResult<Option<Dict<'p>>> {
    let py = response.py();
    let summary = if response.is_instance(&py.import("pydantic")?.getattr("BaseModel")?)? {
        let exclude = pyo3::types::PySet::new(py, ["choices"])?;
        let args = fields!(py,"exclude"=>exclude,"exclude_none"=>true);
        response
            .call_method("model_dump", (), Some(&args))?
            .cast_into::<PyDict>()?
    } else {
        let out = PyDict::new(py);
        for key in [
            "id",
            "created",
            "model",
            "object",
            "system_fingerprint",
            "service_tier",
            "usage",
        ] {
            let value = optional(response, key)?;
            if !value.is_none() {
                out.set_item(key, value)?;
            }
        }
        out
    };
    if let Ok(choices) = optional(response, "choices")?.cast::<PyList>() {
        if !choices.is_empty() {
            let first = choices.get_item(0)?;
            let choice = fields!(py,"finish_reason"=>optional(&first,"finish_reason")?,
                "provider_specific_fields"=>optional(&first,"provider_specific_fields")?);
            summary.set_item("choice", choice)?;
            summary.set_item("choice_count", choices.len())?;
        }
    }
    Ok((!summary.is_empty()).then_some(summary))
}

#[pyfunction]
pub fn _litellm_finish_reason<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    if let Ok(choices) = optional(response, "choices")?.cast::<PyList>() {
        if !choices.is_empty() {
            return _finish_reason(&optional(&choices.get_item(0)?, "finish_reason")?);
        }
    }
    Ok(none(response.py()))
}

#[pyfunction]
pub fn _openai_finish_reason<'p>(event: &Obj<'p>) -> PyResult<Obj<'p>> {
    let response = event.getattr("response")?;
    let status = response.getattr("status")?;
    let details = response.getattr("incomplete_details")?;
    if status.eq("incomplete")? && !details.is_none() {
        let reason = details.getattr("reason")?;
        if reason.is_truthy()? {
            return _finish_reason(
                &PyString::new(event.py(), "incomplete:{}").call_method1("format", (reason,))?,
            );
        }
    }
    _finish_reason(&status)
}

#[test]
fn cost_and_cache_preserve_explicit_zeros() -> PyResult<()> {
    Python::attach(|py| {
        let hidden = fields!(py,"response_cost"=>0.25,"cache_hit"=>false,"api_base"=>"private","additional_headers"=>"private");
        let kwargs = fields!(py,"response_cost"=>0,"cache_hit"=>true,"saved_cache_cost"=>0);
        assert_eq!(_litellm_cost(&kwargs, &hidden)?, Some(0.));
        kwargs.set_item("response_cost", false)?;
        assert_eq!(_litellm_cost(&kwargs, &hidden)?, Some(0.25));
        let result = _litellm_hidden_details(&hidden, &kwargs)?;
        assert!(result
            .eq(fields!(py,"response_cost"=>0.25,"cache_hit"=>false,"saved_cache_cost"=>0))?);
        Ok(())
    })
}
