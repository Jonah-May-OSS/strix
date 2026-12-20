//! The subscription SDK always returns an event stream. Keep the Python
//! async generator as the finalizer for callers that stop reading early.
use super::*;
use pyo3::{
    exceptions::{PyRuntimeError, PyStopAsyncIteration},
    types::PyTuple,
};

#[pyfunction(pass_module)]
fn as_guardrail<'p>(m: &Module<'p>, model: &Obj<'p>, exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    if exc.is_instance(&m.getattr("CodexContentGuardrailError")?)? {
        return Ok(exc.clone());
    }
    if is_content_guardrail_error(m, exc)? {
        return m.call_method1("CodexContentGuardrailError", (model.getattr("model")?, exc));
    }
    Ok(m.py().None().into_bound(m.py()))
}

#[pyfunction]
async fn close_events(events: Py<PyAny>) -> PyResult<()> {
    let result = async {
        let op = Python::attach(|py| -> PyResult<_> {
            let obj = events.bind(py);
            let builtin = py.import("builtins")?;
            for name in ["aclose", "close"] {
                let close = builtin.call_method1("getattr", (obj, name, py.None()))?;
                if close.is_callable() {
                    let result = close.call0()?;
                    if name == "aclose"
                        || py
                            .import("inspect")?
                            .call_method1("isawaitable", (&result,))?
                            .is_truthy()?
                    {
                        return Ok(Some(result.unbind()));
                    }
                    break;
                }
            }
            Ok(None)
        })?;
        if let Some(op) = op {
            await_sdk::wait(op).await?;
        }
        Ok::<(), PyErr>(())
    }
    .await;
    match result {
        Err(e) if Python::attach(|py| e.is_instance_of::<PyException>(py)) => Ok(()),
        other => other,
    }
}

#[pyfunction]
async fn fetch_response(
    model: Py<PyAny>,
    args: Py<PyTuple>,
    stream: bool,
    kwargs: Py<PyDict>,
) -> PyResult<Py<PyAny>> {
    let request = Python::attach(|py| -> PyResult<_> {
        let owner = model.bind(py);
        let mut positional = Vec::with_capacity(args.bind(py).len() + 1);
        positional.push(owner.clone());
        for (index, value) in args.bind(py).iter().enumerate() {
            positional.push(if index == 2 {
                owner.call_method1("_codex_settings", (value,))?
            } else {
                value
            });
        }
        let options = kwargs.bind(py).copy()?;
        options.set_item("stream", true)?;
        let base = py
            .import("agents.models.openai_responses")?
            .getattr("OpenAIResponsesModel")?;
        let positional = PyTuple::new(py, positional)?;
        Ok(base
            .call_method("_fetch_response", positional, Some(&options))
            .map(Bound::unbind))
    })?;
    let result = match request {
        Ok(op) => await_sdk::wait(op).await,
        Err(err) => Err(err),
    };
    let guarded = Python::attach(|py| -> PyResult<_> {
        let events = match result {
            Ok(value) => value,
            Err(err) if err.is_instance_of::<PyException>(py) => {
                let guard = model
                    .bind(py)
                    .call_method1("_as_guardrail", (err.value(py),))?;
                if guard.is_none() || guard.is(err.value(py)) {
                    return Err(err);
                }
                let mapped = PyErr::from_value(guard);
                mapped.set_cause(py, Some(err));
                return Err(mapped);
            }
            Err(err) => return Err(err),
        };
        model.call_method1(py, "_guarded", (events,))
    })?;
    if stream {
        return Ok(guarded);
    }
    aggregate(guarded).await
}

async fn aggregate(events: Py<PyAny>) -> PyResult<Py<PyAny>> {
    let iterator = Python::attach(|py| events.call_method0(py, "__aiter__"))?;
    let mut completed = None;
    loop {
        let op = Python::attach(|py| iterator.call_method0(py, "__anext__"))?;
        let event = match await_sdk::wait(op).await {
            Ok(event) => event,
            Err(e) if Python::attach(|py| e.is_instance_of::<PyStopAsyncIteration>(py)) => break,
            Err(e) => return Err(e),
        };
        Python::attach(|py| -> PyResult<()> {
            let kind = py
                .import("builtins")?
                .call_method1("getattr", (&event, "type", py.None()))?;
            if kind.eq("response.completed")? {
                completed = Some(event.getattr(py, "response")?);
            }
            Ok(())
        })?;
    }
    completed
        .filter(|item| Python::attach(|py| !item.is_none(py)))
        .ok_or_else(|| {
            PyRuntimeError::new_err("ChatGPT backend stream ended without a completed response")
        })
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(fetch_response, m)?)?;
    m.add_function(wrap_pyfunction!(close_events, m)?)?;
    m.add_function(wrap_pyfunction!(as_guardrail, m)?)
}

#[test]
fn prefers_async_cleanup_and_accepts_sync_close() -> PyResult<()> {
    Python::attach(|py| {
        let mocks = py.import("unittest.mock")?;
        let events = py.import("types")?.call_method0("SimpleNamespace")?;
        let close = mocks.call_method0("Mock")?;
        let aclose = mocks.call_method0("AsyncMock")?;
        events.setattr("close", &close)?;
        events.setattr("aclose", &aclose)?;
        let cleanup = wrap_pyfunction!(close_events, py)?;
        let run = py.import("asyncio")?.getattr("run")?;
        run.call1((cleanup.call1((&events,))?,))?;
        aclose.call_method0("assert_awaited_once")?;
        close.call_method0("assert_not_called")?;
        events.delattr("aclose")?;
        run.call1((cleanup.call1((&events,))?,))?;
        close.call_method0("assert_called_once")?;
        Ok(())
    })
}
