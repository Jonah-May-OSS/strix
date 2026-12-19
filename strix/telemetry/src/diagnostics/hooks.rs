//! The SDK calls these hooks on the request task. Do not spawn a new task
//! here: the reply holder and agent attribution are task-local.
use super::*;

// PyO3 exports immutable builtins. Use a writable callable so SDKs that
// inspect hooks before awaiting them recognize the coroutine marker.
#[pyclass(dict, module = "strix.telemetry.diagnostics")]
struct AsyncHook(Py<PyAny>);

#[pymethods]
impl AsyncHook {
    #[pyo3(signature=(*args, **kwargs))]
    fn __call__<'p>(
        &self,
        args: &Bound<'p, PyTuple>,
        kwargs: Option<&Bound<'p, PyDict>>,
    ) -> PyResult<Obj<'p>> {
        self.0.bind(args.py()).call(args, kwargs)
    }
}

fn hook(callback: &Obj<'_>) -> PyResult<Py<PyAny>> {
    let py = callback.py();
    let wrapper = Bound::new(py, AsyncHook(callback.clone().unbind()))?;
    py.import("functools")?
        .call_method1("update_wrapper", (&wrapper, callback))?;
    Ok(py
        .import("inspect")?
        .call_method1("markcoroutinefunction", (wrapper,))?
        .unbind())
}

#[pyfunction]
async fn record_http_reply(response: Py<PyAny>) -> PyResult<()> {
    Python::attach(|py| {
        py.import("strix.telemetry.diagnostics")?
            .call_method1("_record_http_reply", (response,))?;
        Ok(())
    })
}

fn dispatch(
    kwargs: Py<PyAny>,
    response: Py<PyAny>,
    start: Py<PyAny>,
    end: Py<PyAny>,
    outcome: &str,
) -> PyResult<()> {
    Python::attach(|py| {
        log_module(py)?.call_method(
            "_dispatch",
            (kwargs, response, start, end),
            Some(&fields!(py, "outcome" => outcome)),
        )?;
        Ok(())
    })
}

#[pyfunction]
async fn async_log_success_event(
    kwargs: Py<PyAny>,
    response_obj: Py<PyAny>,
    start_time: Py<PyAny>,
    end_time: Py<PyAny>,
) -> PyResult<()> {
    dispatch(kwargs, response_obj, start_time, end_time, "success")
}

#[pyfunction]
async fn async_log_failure_event(
    kwargs: Py<PyAny>,
    response_obj: Py<PyAny>,
    start_time: Py<PyAny>,
    end_time: Py<PyAny>,
) -> PyResult<()> {
    dispatch(kwargs, response_obj, start_time, end_time, "error")
}

// Keep the provider dependency lazy. Only async handlers run in the caller's
// context; a synchronous fallback would lose attribution in a worker thread.
#[pyfunction]
fn _build_litellm_logger(py: Python<'_>) -> PyResult<Obj<'_>> {
    let base = py
        .import("litellm.integrations.custom_logger")?
        .getattr("CustomLogger")?;
    let builtins = py.import("builtins")?;
    let attrs = fields!(py,"__module__"=>"strix.llm.request_log");
    for callback in [
        wrap_pyfunction!(async_log_success_event, py)?,
        wrap_pyfunction!(async_log_failure_event, py)?,
    ] {
        let name = callback.getattr("__name__")?;
        attrs.set_item(
            name,
            builtins.call_method1("staticmethod", (hook(&callback)?,))?,
        )?;
    }
    builtins
        .call_method1("type", ("_StrixRequestLogger", (base,), attrs))?
        .call0()
}

#[pyclass(
    subclass,
    module = "strix.telemetry.diagnostics",
    name = "_LoggingModel",
    get_all
)]
struct LoggingModel {
    _inner: Py<PyAny>,
    _model_name: String,
    _provider: Option<String>,
    _host: Option<String>,
    _route: String,
    _abandoned_only: bool,
}

#[pymethods]
impl LoggingModel {
    #[new]
    #[pyo3(signature=(inner, *, model_name, provider, base_url, route="openai", abandoned_only=false))]
    fn new(
        inner: Py<PyAny>,
        model_name: String,
        provider: Option<String>,
        base_url: &Obj<'_>,
        route: &str,
        abandoned_only: bool,
    ) -> PyResult<Self> {
        let host = api_host(base_url)?
            .extract::<Option<String>>()?
            .or_else(|| {
                (provider.as_deref() == Some("openai")).then(|| "api.openai.com".to_owned())
            });
        Ok(Self {
            _inner: inner,
            _model_name: model_name,
            _provider: provider,
            _host: host,
            _route: route.to_owned(),
            _abandoned_only: abandoned_only,
        })
    }

    #[getter]
    fn model(&self) -> &str {
        &self._model_name
    }

    fn get_retry_advice<'p>(&self, request: &Obj<'p>) -> PyResult<Obj<'p>> {
        self._inner
            .bind(request.py())
            .call_method1("get_retry_advice", (request,))
    }

    fn __traverse__(
        &self,
        visit: pyo3::class::gc::PyVisit<'_>,
    ) -> Result<(), pyo3::class::gc::PyTraverseError> {
        visit.call(&self._inner)
    }
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<LoggingModel>()?;
    m.add(
        "record_http_reply",
        hook(wrap_pyfunction!(record_http_reply, m)?.as_any())?,
    )?;
    m.add_function(wrap_pyfunction!(_build_litellm_logger, m)?)
}
