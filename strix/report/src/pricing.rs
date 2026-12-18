use super::*;
use std::sync::Mutex;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "terminal_stats",
        m.py()
            .import("strix.interface.viewer.native")?
            .getattr("terminal_stats")?,
    )?;
    m.add("_catalog", m.py().None())?;
    m.add_function(wrap_pyfunction!(pricing_models, m)?)?;
    m.add_function(wrap_pyfunction!(sdk_quote, m)?)?;
    m.add_class::<StreamReceipts>()?;
    Ok(())
}
pub fn stats(py: Python<'_>, owner: &str, frame: &[u8], retry: bool) -> PyResult<Vec<u8>> {
    let binary = writer::reporter_path(py)?;
    let m = module(py, owner)?;
    let request = PyBytes::new(py, frame);
    let run = || {
        m.call_method1("terminal_stats", (&binary, &request))?
            .extract::<Vec<u8>>()
    };
    match run() {
        Err(e)
            if retry
                && (e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py)) =>
        {
            run()
        }
        other => other,
    }
}
fn lookup<'p>(
    py: Python<'p>,
    model: &str,
    provider: Option<&str>,
    ledger: bool,
) -> PyResult<Bound<'p, PyTuple>> {
    let entries = py
        .import("litellm")?
        .getattr("model_cost")?
        .cast_into::<PyDict>()?;
    let m = module(py, "pricing")?;
    let mut catalog = m.getattr("_catalog")?;
    if catalog.is_none()
        || !catalog.get_item(0)?.is(&entries)
        || catalog.get_item(1)?.extract::<usize>()? != entries.len()
    {
        catalog = (&entries, entries.len(), uuid(py)?, PyDict::new(py))
            .into_pyobject(py)?
            .into_any();
        m.setattr("_catalog", &catalog)?;
    }
    let cache = catalog.get_item(3)?.cast_into::<PyDict>()?;
    let key = (model, provider, ledger);
    if let Some(hit) = cache.get_item(key)? {
        return Ok(hit.cast_into::<PyTuple>()?);
    }
    let query = dict!(py,
        "key" => catalog.get_item(2)?,
        "model" => model,
        "provider" => provider,
        "ledger" => ledger,
    );
    let ask = || -> PyResult<Vec<u8>> {
        let mut frame = b"pricing\t".to_vec();
        frame.extend(encode(&query)?);
        stats(py, "pricing", &frame, false)
    };
    let mut reply = ask()?;
    if reply == b"null\n" {
        let rows = PyList::empty(py);
        for (name, row) in entries.iter() {
            if row.is_instance_of::<PyDict>() {
                rows.append((
                    name,
                    field(&row, "litellm_provider")?,
                    field(&row, "input_cost_per_token")?,
                    field(&row, "output_cost_per_token")?,
                ))?;
            }
        }
        query.set_item("entries", rows)?;
        reply = ask()?;
    }
    let candidates = PyTuple::new(py, loads(py, &reply)?.extract::<Vec<String>>()?)?;
    if cache.len() >= 512 {
        cache.clear();
    }
    cache.set_item(key, &candidates)?;
    Ok(candidates)
}
#[pyfunction(signature=(model,provider=None,*,ledger=false))]
fn pricing_models<'p>(
    py: Python<'p>,
    model: &str,
    provider: Option<&str>,
    ledger: bool,
) -> PyResult<Bound<'p, PyTuple>> {
    match lookup(py, model, provider, ledger) {
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyException>(py) => {
            log(
                py,
                "warning",
                &format!("Local model pricing unavailable: {e}"),
            );
            Ok(PyTuple::empty(py))
        }
        other => other,
    }
}
#[pyfunction]
fn sdk_quote(payload: &Obj<'_>, models: &Obj<'_>) -> PyResult<Option<f64>> {
    let py = payload.py();
    let cost = py.import("litellm")?.getattr("completion_cost")?;
    for model in models.try_iter()? {
        let model = model?;
        let response = dict!(py, "model" => &model, "usage" => payload);
        let options = dict!(py, "model" => &model, "completion_response" => response);
        match cost.call((), Some(&options)) {
            Ok(value)
                if value.is_exact_instance_of::<pyo3::types::PyFloat>()
                    || value.is_exact_instance_of::<pyo3::types::PyInt>() =>
            {
                let amount = value.extract::<f64>()?;
                if amount.is_finite() && amount > 0.0 {
                    return Ok(Some(amount));
                }
            }
            Err(e) if !e.is_instance_of::<pyo3::exceptions::PyException>(py) => return Err(e),
            _ => {}
        }
    }
    Ok(None)
}

fn label(value: &Obj<'_>) -> Option<String> {
    value.extract().ok()
}
fn billing<'p>(usage: &Obj<'p>, kwargs: &Obj<'p>, hidden: &Obj<'p>) -> PyResult<Dict<'p>> {
    let fields = PyDict::new(usage.py());
    for (name, value) in [
        ("callback", field(kwargs, "response_cost")?),
        ("hidden", field(hidden, "response_cost")?),
        (
            "header",
            field(
                &field(hidden, "additional_headers")?,
                "llm_provider-x-litellm-response-cost",
            )?,
        ),
        ("cost", field(usage, "cost")?),
        (
            "upstream",
            field(&field(usage, "cost_details")?, "upstream_inference_cost")?,
        ),
        ("input", field(usage, "prompt_tokens")?),
        ("output", field(usage, "completion_tokens")?),
        ("total", field(usage, "total_tokens")?),
        (
            "cached",
            field(&field(usage, "prompt_tokens_details")?, "cached_tokens")?,
        ),
    ] {
        if value.is_instance_of::<pyo3::types::PyString>()
            || ((value.is_instance_of::<pyo3::types::PyInt>()
                || value.is_instance_of::<pyo3::types::PyFloat>())
                && value.extract::<f64>().is_ok_and(f64::is_finite))
        {
            fields.set_item(name, value)?;
        }
    }
    if !fields.is_empty() {
        fields.set_item("byok", field(usage, "is_byok")?.is_truthy()?)?;
    }
    Ok(fields)
}

#[pyclass(module = "strix.report.pricing", frozen)]
pub struct StreamReceipts {
    checkpoints: Mutex<Vec<Vec<u8>>>,
}
impl StreamReceipts {
    // Release the interpreter lock while waiting for the partition table.
    // The exchange can itself release the GIL during blocking pipe I/O.
    fn exchange<'p>(&self, row: &Dict<'p>) -> PyResult<(Bound<'p, PyBytes>, Value)> {
        use pyo3::sync::MutexExt;
        let py = row.py();
        let slot = field(row, "id")?.hash()?.rem_euclid(256) as usize;
        let mut request = b"callback\t".to_vec();
        request.extend(encode(row)?);
        request.push(b'\t');
        let mut table = self
            .checkpoints
            .lock_py_attached(py)
            .map_err(|_| PyRuntimeError::new_err("Billing lock poisoned"))?;
        request.extend(&table[slot]);
        let reply = stats(py, "pricing", &request, true)?;
        let raw = reply.strip_suffix(b"\n").unwrap_or(&reply);
        let invalid = || PyOSError::new_err("Invalid billing response");
        let pos = raw.iter().position(|&c| c == b'\t').ok_or_else(invalid)?;
        let (payload, rest) = raw.split_at(pos);
        let checkpoint = &rest[1..];
        let value = decode(payload).map_err(|_| invalid())?;
        let valid = if field(row, "action")?.eq("remember")? {
            if field(row, "block")?.is_none() {
                value.is_null()
            } else {
                value["kind"] == "provider"
            }
        } else {
            value.as_array().is_some_and(|v| v.len() == 2)
        };
        if !valid {
            return Err(invalid());
        }
        if checkpoint != b"same" {
            if checkpoint
                .iter()
                .any(|c| matches!(c, b'\r' | b'\n' | b'\t'))
                || !decode(checkpoint).is_ok_and(|v| v.is_object())
            {
                return Err(invalid());
            }
            table[slot] = checkpoint.to_vec();
        }
        Ok((PyBytes::new(py, payload), value))
    }
}
#[pymethods]
impl StreamReceipts {
    #[new]
    fn new() -> Self {
        Self {
            checkpoints: Mutex::new(vec![b"{}".to_vec(); 256]),
        }
    }
    fn clear(&self, py: Python<'_>) -> PyResult<()> {
        use pyo3::sync::MutexExt;
        self.checkpoints
            .lock_py_attached(py)
            .map_err(|_| PyRuntimeError::new_err("Billing lock poisoned"))?
            .fill(b"{}".to_vec());
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(response_id,usage,provider=None,*,agent_id=None,block=None,subscription=false))]
    fn remember<'p>(
        &self,
        py: Python<'p>,
        response_id: &Obj<'p>,
        usage: &Obj<'p>,
        provider: Option<&Obj<'p>>,
        agent_id: Option<&str>,
        block: Option<i64>,
        subscription: bool,
    ) -> PyResult<Bound<'p, PyBytes>> {
        let none = py.None().into_bound(py);
        let query = dict!(py,
            "action" => "remember",
            "id" => label(response_id),
            "provider" => provider.and_then(label),
            "fields" => billing(usage, &none,&none)?,
            "agent" => agent_id,
            "block" => block,
            "subscription" => subscription,
        );
        Ok(self.exchange(&query)?.0)
    }
    fn settle<'p>(
        &self,
        py: Python<'p>,
        kwargs: &Obj<'p>,
        response: &Obj<'p>,
    ) -> PyResult<Option<f64>> {
        let mut usage = field(response, "usage")?;
        if usage.hasattr("model_dump")? && !usage.hasattr("prompt_tokens")? {
            usage = usage.call_method0("model_dump")?;
        }
        let fields = billing(&usage, kwargs, &field(response, "_hidden_params")?)?;
        let provider = field(&field(kwargs, "litellm_params")?, "custom_llm_provider")?;
        let query = dict!(py,
            "action" => "settle",
            "id" => label(&field(response, "id")?),
            "fields" => fields,
            "model" => label(&field(kwargs, "model")?),
            "response_model" => label(&field(response, "model")?),
            "provider" => label(&provider),
        );
        let (_, value) = self.exchange(&query)?;
        if value[1].is_null() {
            return Ok(value[0].as_f64());
        }
        if usage.hasattr("model_dump")? {
            usage = usage.call_method0("model_dump")?;
        }
        if !usage.is_instance_of::<PyDict>() {
            return Ok(None);
        }
        let model = value[1][0]
            .as_str()
            .ok_or_else(|| PyOSError::new_err("Invalid billing model"))?;
        let models = pricing_models(py, model, value[1][1].as_str(), false)?;
        sdk_quote(&usage, &models)
    }
}
