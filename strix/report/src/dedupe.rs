//! Bind the SDK only when a comparison needs a model. The native worker
//! selects the comparison fields and verifies any proposed duplicate ID.
use super::*;
use futures_channel::oneshot;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(load_settings, m)?)?;
    m.add_function(wrap_pyfunction!(configure_sdk_model_defaults, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_dedupe_model, m)?)?;
    m.add_function(wrap_pyfunction!(_dedupe_model_settings, m)?)?;
    m.add_function(wrap_pyfunction!(check_duplicate, m)?)?;
    Ok(())
}
#[pyfunction]
fn load_settings(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.config")?.call_method0("load_settings")
}
#[pyfunction]
fn configure_sdk_model_defaults(settings: &Obj<'_>) -> PyResult<()> {
    settings
        .py()
        .import("strix.config.models")?
        .call_method1("configure_sdk_model_defaults", (settings,))?;
    Ok(())
}
#[pyfunction]
fn resolve_dedupe_model<'p>(dedupe: &Obj<'p>, model_name: &str) -> PyResult<Obj<'p>> {
    let py = dedupe.py();
    let opts = PyDict::new(py);
    if dedupe.getattr("model")?.is_truthy()? {
        for (key, attr) in [("api_key", "api_key"), ("base_url", "api_base")] {
            let text = string(&dedupe.getattr(attr)?);
            if !text.trim().is_empty() {
                opts.set_item(key, text.trim())?;
            }
        }
    }
    py.import("strix.config.models")?
        .getattr("StrixProvider")?
        .call((), Some(&opts))?
        .call_method1("get_model", (model_name,))
}
#[pyfunction]
fn _dedupe_model_settings<'p>(
    dedupe: &Obj<'p>,
    model_name: &str,
    request_timeout: Option<f64>,
) -> PyResult<Obj<'p>> {
    let py = dedupe.py();
    // Never forward the main model's credentials, headers or request body
    // when a dedicated comparison model was selected.
    let source = if dedupe.getattr("model")?.is_truthy()? {
        dedupe.clone()
    } else {
        module(py, "dedupe")?
            .call_method0("load_settings")?
            .getattr("llm")?
    };
    let opts = dict!(py,
        "model_name" => model_name,
        "force_required_tool_choice" => false,
        "request_timeout" => request_timeout,
        "has_tools" => false,
        "extra_headers" => source.getattr("extra_headers")?,
        "extra_body" => source.getattr("extra_body")?,
    );
    py.import("strix.core.inputs")?.call_method(
        "make_model_settings",
        (dedupe.getattr("reasoning_effort")?,),
        Some(&opts),
    )
}

type Answer = PyResult<Py<PyAny>>;
#[pyclass]
struct Completion {
    sender: Option<oneshot::Sender<Answer>>,
}
#[pymethods]
impl Completion {
    fn __call__(&mut self, future: &Obj<'_>) {
        if let Some(tx) = self.sender.take() {
            let _ = tx.send(future.call_method0("result").map(Bound::unbind));
        }
    }
}
struct Pending {
    task: Py<PyAny>,
    receiver: oneshot::Receiver<Answer>,
    ids: Py<PyAny>,
    name: String,
}
impl Drop for Pending {
    fn drop(&mut self) {
        Python::attach(|py| {
            let task = self.task.bind(py);
            if task
                .call_method0("done")
                .and_then(|v| v.is_truthy())
                .is_ok_and(|done| !done)
            {
                let _ = task.call_method0("cancel");
            }
        });
    }
}
enum Comparison {
    Ready(Py<PyAny>),
    Await(Pending),
}
fn start(py: Python<'_>, candidate: Py<PyAny>, existing: Py<PyAny>) -> PyResult<Comparison> {
    let data = dict!(py, "candidate" => candidate, "existing_reports" => existing);
    let plan = writer::format_document("report-compare", &data)?;
    if let Some(decision) = plan.get_item("decision")? {
        return Ok(Comparison::Ready(decision.unbind()));
    }
    let adapter = module(py, "dedupe")?;
    let settings = adapter.call_method0("load_settings")?;
    let config = settings.getattr("dedupe")?;
    let llm = settings.getattr("llm")?;
    let mut name = string(&config.getattr("model")?).trim().to_owned();
    if name.is_empty() {
        name = string(&llm.getattr("model")?).trim().to_owned();
    }
    if name.is_empty() {
        let result = dict!(py,
            "is_duplicate" => false,
            "duplicate_id" => "",
            "confidence" => 0.0,
            "reason" => "No LLM model configured; skipping dedupe check",
        );
        return Ok(Comparison::Ready(result.into_any().unbind()));
    }
    adapter.call_method1("configure_sdk_model_defaults", (settings,))?;
    let model = adapter.call_method1("resolve_dedupe_model", (&config, &name))?;
    let opts = _dedupe_model_settings(&config, &name, llm.getattr("timeout")?.extract()?)?;
    let disabled = py
        .import("agents.models.interface")?
        .getattr("ModelTracing")?
        .getattr("DISABLED")?;
    let args = dict!(py,
        "system_instructions" => field(&plan, "system")?,
        "input" => field(&plan, "input")?,
        "model_settings" => opts,
        "tools" => PyList::empty(py),
        "output_schema" => py.None(),
        "handoffs" => PyList::empty(py),
        "tracing" => disabled,
        "previous_response_id" => py.None(),
        "conversation_id" => py.None(),
        "prompt" => py.None(),
    );
    let future = model.call_method("get_response", (), Some(&args))?;
    let task = py
        .import("asyncio")?
        .call_method1("ensure_future", (future,))?;
    let (tx, receiver) = oneshot::channel();
    task.call_method1(
        "add_done_callback",
        (Bound::new(py, Completion { sender: Some(tx) })?,),
    )?;
    Ok(Comparison::Await(Pending {
        task: task.unbind(),
        receiver,
        ids: field(&plan, "ids")?.unbind(),
        name,
    }))
}
fn finish(py: Python<'_>, pending: &Pending, response: Py<PyAny>) -> Answer {
    let response = response.bind(py);
    let state = state::active(py)?;
    if !state.is_none() {
        let opts = dict!(py,
            "agent_id" => "dedupe",
            "agent_name" => "dedupe",
            "model" => &pending.name,
            "usage" => response.getattr("usage")?,
        );
        state.call_method("record_sdk_usage", (), Some(&opts))?;
    }
    let message = py
        .import("openai.types.responses")?
        .getattr("ResponseOutputMessage")?;
    let mut text = String::new();
    for item in response.getattr("output")?.try_iter()? {
        let item = item?;
        if item.is_instance(&message)? {
            for part in item.getattr("content")?.try_iter()? {
                text.push_str(&string(&field(&part?, "text")?));
            }
        }
    }
    let data = dict!(py, "content" => text, "ids" => &pending.ids);
    Ok(writer::format_document("report-decision", &data)?
        .into_any()
        .unbind())
}
async fn compare(candidate: Py<PyAny>, existing: Py<PyAny>) -> Answer {
    match Python::attach(|py| start(py, candidate, existing))? {
        Comparison::Ready(value) => Ok(value),
        Comparison::Await(mut pending) => {
            let answer = (&mut pending.receiver)
                .await
                .map_err(|_| PyRuntimeError::new_err("Comparison task dropped"))??;
            Python::attach(|py| finish(py, &pending, answer))
        }
    }
}
#[pyfunction]
async fn check_duplicate(candidate: Py<PyAny>, existing_reports: Py<PyAny>) -> Answer {
    match compare(candidate, existing_reports).await {
        Ok(result) => Ok(result),
        Err(e) => Python::attach(|py| {
            if !e.is_instance_of::<pyo3::exceptions::PyException>(py) {
                return Err(e);
            }
            let reason = format!("Deduplication check failed: {e}");
            log(py, "error", &reason);
            Ok(dict!(py, "is_duplicate" => false, "duplicate_id" => "", "confidence" => 0.0, "reason" => reason, "error" => e.to_string()).into_any().unbind())
        }),
    }
}
