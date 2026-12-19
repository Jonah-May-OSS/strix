//! Provider-independent diagnostic records. Keep dataclass metadata and
//! pickle paths stable for applications that consume request events.
use super::*;
use pyo3::exceptions::PyGeneratorExit;
type Module<'p> = Bound<'p, PyModule>;

enum DefaultValue {
    Required,
    Null,
    Zero,
}
use DefaultValue::*;

#[pyfunction]
fn to_dict<'p>(event: &Obj<'p>) -> PyResult<Obj<'p>> {
    let out = event
        .py()
        .import("dataclasses")?
        .call_method1("asdict", (event,))?;
    for key in ["started_at", "finished_at"] {
        out.set_item(key, event.getattr(key)?.call_method0("isoformat")?)?;
    }
    Ok(out)
}

fn record(
    m: &Module<'_>,
    name: &str,
    doc: &str,
    fields: &[(&str, &str, DefaultValue)],
) -> PyResult<()> {
    let py = m.py();
    let dc = py.import("dataclasses")?;
    let specs = PyList::empty(py);
    for (key, annotation, default) in fields {
        let options = PyDict::new(py);
        match default {
            Null => options.set_item("default", py.None())?,
            Zero => options.set_item("default", 0)?,
            Required => {}
        }
        specs.append((
            key,
            annotation,
            dc.call_method("field", (), Some(&options))?,
        ))?;
    }
    let ns = PyDict::new(py);
    ns.set_item("__doc__", doc)?;
    if name == "LlmRequestEvent" {
        // Bind the native function as an instance method.
        ns.set_item(
            "to_dict",
            py.import("functools")?
                .call_method1("partialmethod", (wrap_pyfunction!(to_dict, m)?,))?,
        )?;
    }
    let kwargs = PyDict::new(py);
    kwargs.set_item("module", "strix.llm.request_log")?;
    kwargs.set_item("frozen", name != "HttpReply")?;
    kwargs.set_item("namespace", ns)?;
    m.add(
        name,
        dc.call_method("make_dataclass", (name, specs), Some(&kwargs))?,
    )
}

#[pyfunction]
fn _header_plan<'p>(keys: &Obj<'p>) -> PyResult<Obj<'p>> {
    // Only names and sensitivity flags belong in the cache key.
    let py = keys.py();
    let kwargs = PyDict::new(py);
    kwargs.set_item("keys", keys)?;
    let plan =
        log_module(py)?.call_method("local_policy", ("diagnostic_headers",), Some(&kwargs))?;
    py.import("builtins")?.call_method1("dict", (plan,))
}

#[pyfunction]
fn _detail_policy(py: Python<'_>) -> PyResult<Obj<'_>> {
    let plan = log_module(py)?.call_method1("local_policy", ("diagnostic_policy",))?;
    py.import("builtins")?.call_method1("dict", (plan,))
}

#[pyfunction(pass_module)]
fn _reset_http_reply(m: &Module<'_>, token: &Obj<'_>) -> PyResult<()> {
    // A generator may be finalized in a different asyncio context.
    match m.getattr("_http_reply")?.call_method1("reset", (token,)) {
        Err(err) if !err.is_instance_of::<PyValueError>(m.py()) => Err(err),
        _ => Ok(()),
    }
}

#[pyfunction]
pub(super) fn _is_abandonment(exc: &Obj<'_>) -> PyResult<bool> {
    Ok(exc.is_instance_of::<PyGeneratorExit>()
        || exc.is_instance(&exc.py().import("asyncio")?.getattr("CancelledError")?)?)
}

#[pyfunction]
pub(super) fn _request_timing<'p>(
    started: &Obj<'p>,
    started_mono: f64,
    streaming: bool,
    first_event_mono: Option<f64>,
    finish_reason: Option<&str>,
) -> PyResult<Dict<'p>> {
    let py = started.py();
    let dt = py.import("datetime")?;
    let out = PyDict::new(py);
    let elapsed = |end: f64| ((end - started_mono) * 1000.0) as u64;
    out.set_item("started_at", started)?;
    out.set_item(
        "finished_at",
        dt.getattr("datetime")?
            .call_method1("now", (dt.getattr("UTC")?,))?,
    )?;
    out.set_item(
        "duration_ms",
        elapsed(py.import("time")?.call_method0("monotonic")?.extract()?),
    )?;
    out.set_item("streaming", streaming)?;
    out.set_item(
        "time_to_first_token_ms",
        first_event_mono.filter(|_| streaming).map(elapsed),
    )?;
    out.set_item("finish_reason", finish_reason)?;
    Ok(out)
}

#[pyfunction]
pub(super) fn _openrouter_error_type<'p>(error: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let Ok(row) = error.cast::<PyDict>() else {
        return Ok(None);
    };
    let Some(meta) = row.get_item("metadata")? else {
        return Ok(None);
    };
    let Ok(fields) = meta.cast::<PyDict>() else {
        return Ok(None);
    };
    fields.get_item("error_type")
}

// Dataclasses resolve string annotations through the declaring module.
// Delay construction until request_log is in sys.modules.
#[pyfunction(pass_module)]
fn _init_request_records(m: &Module<'_>) -> PyResult<()> {
    if m.hasattr("LlmRequestSink")? {
        return Ok(());
    }
    let py = m.py();
    let literal = py.import("typing")?.getattr("Literal")?;
    m.add("Outcome", literal.get_item(("success", "error"))?)?;
    m.add("Route", literal.get_item(("litellm", "openai"))?)?;
    record(
        m,
        "LlmCallContext",
        "Who is making the call, and which replay of the turn this is.",
        &[
            ("agent_id", "str | None", Null),
            ("agent_name", "str | None", Null),
            ("retry_attempt", "int", Zero),
        ],
    )?;
    record(
        m,
        "LlmRequestEvent",
        "One attempt against a model provider.",
        &[
            ("call_id", "str", Required),
            ("route", "Route", Required),
            ("provider", "str | None", Required),
            ("model", "str", Required),
            ("api_host", "str | None", Required),
            ("streaming", "bool", Required),
            ("outcome", "Outcome", Required),
            ("status_code", "int | None", Required),
            ("provider_request_id", "str | None", Required),
            ("response_id", "str | None", Required),
            ("error_type", "str | None", Required),
            ("error_message", "str | None", Required),
            ("started_at", "datetime", Required),
            ("finished_at", "datetime", Required),
            ("duration_ms", "int", Required),
            ("input_tokens", "int | None", Null),
            ("output_tokens", "int | None", Null),
            ("cached_input_tokens", "int | None", Null),
            ("total_tokens", "int | None", Null),
            ("cost_usd", "float | None", Null),
            ("agent_id", "str | None", Null),
            ("agent_name", "str | None", Null),
            ("retry_attempt", "int", Zero),
            ("request_bytes", "int | None", Null),
            ("response_bytes", "int | None", Null),
            ("time_to_first_token_ms", "int | None", Null),
            ("finish_reason", "str | None", Null),
            ("response_headers", "dict[str, str] | None", Null),
            ("details", "dict[str, Any] | None", Null),
        ],
    )?;
    record(
        m,
        "HttpReply",
        "Status and headers received during one provider attempt.",
        &[
            ("status_code", "int | None", Null),
            ("headers", "dict[str, str] | None", Null),
            ("upstream_provider", "str | None", Null),
            ("upstream_error_type", "str | None", Null),
        ],
    )?;
    record(
        m,
        "_OpenAiRequest",
        "What the wrapper knows about one native request before it is sent.",
        &[
            ("size", "int | None", Required),
            ("details", "dict[str, Any]", Required),
        ],
    )?;

    let args = PyList::new(py, [m.getattr("LlmRequestEvent")?])?;
    m.add(
        "LlmRequestSink",
        py.import("collections.abc")?
            .getattr("Callable")?
            .get_item((args, py.None()))?,
    )?;
    Ok(())
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add_function(wrap_pyfunction!(_init_request_records, m)?)?;
    let cache = py.import("functools")?.getattr("lru_cache")?;
    m.add(
        "_header_plan",
        cache
            .call1((64,))?
            .call1((wrap_pyfunction!(_header_plan, m)?,))?,
    )?;
    m.add(
        "_detail_policy",
        cache
            .call1((1,))?
            .call1((wrap_pyfunction!(_detail_policy, m)?,))?,
    )?;
    m.add_function(wrap_pyfunction!(_reset_http_reply, m)?)?;
    m.add_function(wrap_pyfunction!(_is_abandonment, m)?)?;
    m.add_function(wrap_pyfunction!(_openrouter_error_type, m)?)?;
    m.add_function(wrap_pyfunction!(_request_timing, m)?)
}

#[test]
fn request_records_keep_dataclass_and_timing_contracts() -> PyResult<()> {
    Python::attach(|py| {
        let module = py.import("strix.llm.request_log")?;
        let context = module.call_method0("LlmCallContext")?;
        assert!(context.setattr("retry_attempt", 5).is_err());
        let reply = module.call_method0("HttpReply")?;
        reply.setattr("status_code", 204)?;
        let started = py
            .import("datetime")?
            .call_method1("datetime", (2025, 1, 1))?;
        let timing = _request_timing(&started, 10.0, true, Some(9.0), None)?;
        assert!(timing.get_item("time_to_first_token_ms")?.unwrap().eq(0)?);
        timing.set_item("finished_at", &started)?;
        timing.set_item("call_id", "id")?;
        timing.set_item("route", "openai")?;
        timing.set_item("model", "example")?;
        timing.set_item("outcome", "success")?;
        timing.set_item("status_code", 204)?;
        for key in [
            "provider",
            "api_host",
            "provider_request_id",
            "response_id",
            "error_type",
            "error_message",
        ] {
            timing.set_item(key, py.None())?;
        }
        let event = module.getattr("LlmRequestEvent")?.call((), Some(&timing))?;
        let row = event.call_method0("to_dict")?;
        assert!(row.get_item("started_at")?.eq("2025-01-01T00:00:00")?);
        assert!(row
            .get_item("finished_at")?
            .eq(row.get_item("started_at")?)?);
        assert!(row.get_item("details")?.is_none());
        Ok(())
    })
}
