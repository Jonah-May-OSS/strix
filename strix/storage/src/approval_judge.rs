//! Safety review only. Cancellation and process exits must propagate, never
//! be treated as an unavailable reviewer. Log status codes, not request data.
use super::*;
use crate::await_sdk::wait;
use pyo3::{exceptions::PyException, types::PyInt};

fn policy(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.core.action_approvals")
}

async fn ask(
    reviewer: &Py<PyAny>,
    payload: &Py<PyDict>,
    prompt: &str,
    effort: &str,
) -> PyResult<Py<PyAny>> {
    let (model, request) = Python::attach(|py| -> PyResult<_> {
        let reviewer = reviewer.bind(py);
        let model = reviewer.getattr("model")?;
        let request = reviewer
            .call_method1("request", (prompt, payload, effort))?
            .cast_into::<PyDict>()?;
        Ok((model.unbind(), request.unbind()))
    })?;
    let response = async {
        let op = Python::attach(|py| {
            model
                .bind(py)
                .call_method("get_response", (), Some(request.bind(py)))
                .map(Bound::unbind)
        })?;
        wait(op).await
    }
    .await;
    Python::attach(|py| match response {
        Ok(value) => Ok(approval::approval_text(value.bind(py))?.unbind()),
        Err(error) if error.is_instance_of::<PyException>(py) => {
            let wrapped = PyErr::from_value(
                policy(py)?.call_method1("_JudgeModelError", (error.value(py), model))?,
            );
            wrapped.set_cause(py, Some(error));
            Err(wrapped)
        }
        Err(error) => Err(error),
    })
}

#[pyfunction]
pub(super) async fn judge_approval(judge: Py<PyAny>, state: Py<PyDict>) -> PyResult<Py<PyAny>> {
    let (reviewer, filtered) = Python::attach(|py| -> PyResult<_> {
        let judge = judge.bind(py);
        let reviewer = py.import("strix.config")?.call_method1(
            "approval_reviewer",
            (judge.getattr("settings")?, judge.getattr("default_model")?),
        )?;
        let filtered = state.bind(py).copy()?;
        filtered.call_method1("pop", ("registered_test_objects", py.None()))?;
        Ok((reviewer.unbind(), filtered.unbind()))
    })?;
    let first = ask(
        &reviewer,
        &filtered,
        approval_review::PREFILTER_INSTRUCTIONS,
        "none",
    )
    .await?;
    let safe = Python::attach(|py| {
        first
            .bind(py)
            .call_method0("strip")?
            .call_method1("strip", ("\".`",))?
            .call_method0("lower")?
            .eq("safe")
    })?;
    if safe {
        return Python::attach(|py| {
            Ok((false, "safe", "First pass found no risk.")
                .into_pyobject(py)?
                .into_any()
                .unbind())
        });
    }
    let text = ask(
        &reviewer,
        &state,
        approval_review::LLM_SYSTEM_PROMPT,
        "medium",
    )
    .await?;
    Python::attach(|py| {
        Ok(
            approval::parse_approval(text.bind(py), &policy(py)?.getattr("CATEGORIES")?)?
                .into_pyobject(py)?
                .into_any()
                .unbind(),
        )
    })
}

fn status_code<'p>(error: &Obj<'p>) -> PyResult<Obj<'p>> {
    match error.getattr("status_code") {
        Ok(code) if code.is_instance_of::<PyInt>() => Ok(code),
        Err(e) if !e.is_instance_of::<pyo3::exceptions::PyAttributeError>(error.py()) => Err(e),
        _ => Ok(error.py().None().into_bound(error.py())),
    }
}

struct ReviewFailure {
    status: Py<PyAny>,
    retry: Option<Py<PyAny>>,
}

fn retry_request(
    py: Python<'_>,
    exc: &PyErr,
    attempt: usize,
    limit: usize,
) -> PyResult<ReviewFailure> {
    let m = policy(py)?;
    let wrapper = exc.value(py);
    let wrapped = wrapper.is_instance(&m.getattr("_JudgeModelError")?)?;
    let error = if wrapped {
        wrapper.getattr("error")?
    } else {
        wrapper.clone().into_any()
    };
    let code = status_code(&error)?;
    if attempt > limit
        || error.is_instance(&m.getattr("BadRequestError")?)?
        || code.eq(400)?
        || code.eq(413)?
    {
        return Ok(ReviewFailure {
            status: code.unbind(),
            retry: None,
        });
    }
    let fields = PyDict::new(py);
    fields.set_item("error", error)?;
    fields.set_item("attempt", attempt)?;
    fields.set_item("stream", false)?;
    let advice = if wrapped {
        let request = m.call_method("ModelRetryAdviceRequest", (), Some(&fields))?;
        wrapper
            .getattr("model")?
            .call_method1("get_retry_advice", (request,))?
    } else {
        py.None().into_bound(py)
    };
    let retry = m.getattr("DEFAULT_MODEL_RETRY")?;
    fields.set_item("max_retries", limit)?;
    fields.set_item("retry_policy", retry.getattr("policy")?)?;
    fields.set_item("retry_backoff", retry.getattr("backoff")?)?;
    fields.set_item("replay_unsafe_request", false)?;
    fields.set_item("emitted_retry_unsafe_event", false)?;
    fields.set_item("provider_advice", advice)?;
    Ok(ReviewFailure {
        status: code.unbind(),
        retry: Some(
            m.call_method("_evaluate_retry", (), Some(&fields))?
                .unbind(),
        ),
    })
}

#[pyfunction]
pub(super) async fn evaluate_approval(guard: Py<PyAny>, state: Py<PyDict>) -> PyResult<Py<PyAny>> {
    let limit = Python::attach(|py| -> PyResult<_> {
        Ok(policy(py)?
            .getattr("DEFAULT_MODEL_RETRY")?
            .getattr("max_retries")?
            .extract::<Option<usize>>()?
            .unwrap_or_default())
    })?;
    for attempt in 1..=limit.saturating_add(1) {
        let result = async {
            let op = Python::attach(|py| {
                guard
                    .bind(py)
                    .getattr("judge")?
                    .call_method1("evaluate", (&state,))
                    .map(Bound::unbind)
            })?;
            wait(op).await
        }
        .await;
        let error = match result {
            Err(e) if Python::attach(|py| e.is_instance_of::<PyException>(py)) => e,
            other => return other,
        };
        let ReviewFailure { status, retry } =
            Python::attach(|py| retry_request(py, &error, attempt, limit))?;
        let decision = match retry {
            Some(op) => Some(wait(op).await?),
            None => None,
        };
        let sleep = Python::attach(|py| -> PyResult<_> {
            let m = policy(py)?;
            let retry = match decision.as_ref() {
                Some(d) if d.bind(py).getattr("retry")?.is_truthy()? => {
                    Some(d.bind(py).getattr("delay")?)
                }
                _ => None,
            };
            m.getattr("logger")?.call_method1(
                "warning",
                (
                    "Action approval judge failed (attempt=%d, status=%s, will_retry=%s)",
                    attempt,
                    status,
                    retry.is_some(),
                ),
            )?;
            let Some(delay) = retry else { return Ok(None) };
            let delay = if delay.is_truthy()? {
                delay
            } else {
                0.0_f64.into_pyobject(py)?.into_any()
            };
            Ok(Some(
                py.import("asyncio")?
                    .call_method1("sleep", (delay,))?
                    .unbind(),
            ))
        })?;
        let Some(op) = sleep else { break };
        wait(op).await?;
    }
    Ok(Python::attach(|py| py.None()))
}

#[test]
fn only_numeric_http_status_is_safe_to_log() -> PyResult<()> {
    Python::attach(|py| {
        let exc = py.get_type::<PyException>().call0()?;
        assert!(status_code(&exc)?.is_none());
        exc.setattr("status_code", "response text")?;
        assert!(status_code(&exc)?.is_none());
        exc.setattr("status_code", 413)?;
        assert!(status_code(&exc)?.eq(413)?);
        Ok(())
    })
}
