//! Host-side elapsed time and usage attribution. No tool inputs, results,
//! or message text are retained in the timing records.
use super::*;
use pyo3::types::PyString;

fn clock(py: Python<'_>) -> PyResult<f64> {
    py.import("time")?.call_method0("monotonic")?.extract()
}

#[pyfunction]
fn begin_timing(starts: &Dict<'_>, context: &Obj<'_>) -> PyResult<()> {
    let id = field(context, "tool_call_id")?;
    if id.is_instance_of::<PyString>() {
        let py = starts.py();
        let dt = py.import("datetime")?;
        let now = dt
            .getattr("datetime")?
            .call_method1("now", (dt.getattr("UTC")?,))?;
        starts.set_item(id, (now, clock(py)?))?;
    }
    Ok(())
}

#[pyfunction]
fn finish_timing(starts: &Dict<'_>, context: &Obj<'_>, tool: &Obj<'_>) -> PyResult<()> {
    let id = field(context, "tool_call_id")?;
    if !id.is_instance_of::<PyString>() {
        return Ok(());
    }
    let py = starts.py();
    let start = starts.call_method1("pop", (id, py.None()))?;
    if start.is_none() {
        return Ok(());
    }
    let ctx = context.getattr("context")?;
    let agent_id = match ctx.cast::<PyDict>() {
        Ok(d) => d
            .get_item("agent_id")?
            .filter(|s| s.is_instance_of::<PyString>()),
        Err(_) => None,
    };
    let name = tool.getattr("name")?;
    let elapsed = (clock(py)? - start.get_item(1)?.extract::<f64>()?) * 1000.0;
    let fields = dict!(py,"started_at"=>start.get_item(0)?,"agent_id"=>agent_id,"tool"=>name,
        "duration_ms"=>py.import("builtins")?.call_method1("round",(elapsed,))?);
    module(py, "state")?.call_method("record_tool_call", (), Some(&fields))?;
    Ok(())
}

#[pyfunction]
fn usage_identity<'p>(
    ctx: &Dict<'p>,
    agent: &Obj<'p>,
    fallback: &Obj<'p>,
    model_key: &str,
) -> PyResult<Dict<'p>> {
    let py = ctx.py();
    let mut name = field(agent, "name")?;
    if !name.is_instance_of::<PyString>() {
        name = py.None().into_bound(py);
    }
    let mut id = field(ctx, "agent_id")?;
    if !id.is_instance_of::<PyString>() || !id.is_truthy()? {
        id = if name.is_truthy()? {
            name.clone()
        } else {
            PyString::new(py, "unknown").into_any()
        };
    }
    let model = field(ctx, model_key)?;
    let model = if model.is_truthy()? { &model } else { fallback };
    Ok(dict!(py,"agent_id"=>id,"agent_name"=>name,"model"=>model))
}

/// Failures in optional usage telemetry must not skip the subsequent cost check.
#[pyfunction]
fn record_response_usage(
    state: &Obj<'_>,
    ctx: &Dict<'_>,
    agent: &Obj<'_>,
    response: &Obj<'_>,
    fallback: &Obj<'_>,
    model_key: &str,
) -> PyResult<()> {
    let py = ctx.py();
    let args = usage_identity(ctx, agent, fallback, model_key)?;
    let record = || {
        args.set_item("usage", response.getattr("usage")?)?;
        state.call_method("record_sdk_usage", (), Some(&args))
    };
    if let Err(err) = record() {
        if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
            return Err(err);
        }
        let options = dict!(py,"exc_info"=>err.value(py));
        py.import("logging")?
            .call_method1("getLogger", ("strix.core.hooks",))?
            .call_method(
                "exception",
                (
                    "failed to record SDK usage for agent %s",
                    field(&args, "agent_id")?,
                ),
                Some(&options),
            )?;
    }
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(begin_timing, m)?)?;
    m.add_function(wrap_pyfunction!(finish_timing, m)?)?;
    m.add_function(wrap_pyfunction!(mcp_roster_payload, m)?)?;
    m.add_function(wrap_pyfunction!(record_mcp_connections, m)?)?;
    m.add_function(wrap_pyfunction!(persist_mcp_status, m)?)?;
    m.add_function(wrap_pyfunction!(note_exit_reason, m)?)?;
    m.add_function(wrap_pyfunction!(record_response_usage, m)?)?;
    m.add_function(wrap_pyfunction!(usage_identity, m)?)
}

#[test]
fn attribution_has_explicit_fallbacks() -> PyResult<()> {
    Python::attach(|py| {
        let ctx = PyDict::new(py);
        let agent = py.import("types")?.call_method0("SimpleNamespace")?;
        let model = PyString::new(py, "default");
        let info = usage_identity(&ctx, &agent, &model, "model")?;
        assert!(info.as_any().get_item("agent_id")?.eq("unknown")?);
        assert!(info.as_any().get_item("model")?.eq("default")?);
        ctx.set_item("agent_id", 123)?;
        ctx.set_item("model", "local")?;
        agent.setattr("name", "Example")?;
        let info = usage_identity(&ctx, &agent, &model, "model")?;
        assert!(info.as_any().get_item("agent_id")?.eq("Example")?);
        assert!(info.as_any().get_item("model")?.eq("local")?);
        Ok(())
    })
}

/// Persist only public lifecycle fields. Registry rows can carry other
/// attributes which must never enter the run log.
#[pyfunction]
fn mcp_roster_payload<'p>(registry: &Obj<'p>) -> PyResult<Vec<Dict<'p>>> {
    let mut rows = Vec::new();
    for item in registry.call_method0("statuses")?.try_iter()? {
        let item = item?;
        let row = PyDict::new(registry.py());
        for name in ["name", "provider", "tool_count", "dead", "state"] {
            row.set_item(name, item.getattr(name)?)?;
        }
        rows.push(row);
    }
    Ok(rows)
}

#[pyfunction]
fn record_mcp_connections(connection_names: &Obj<'_>) -> PyResult<()> {
    let state = state::active(connection_names.py())?;
    if !state.is_none() {
        state.call_method1("record_mcp_connections", (connection_names,))?;
    }
    Ok(())
}

#[pyfunction]
fn persist_mcp_status(roster: &Obj<'_>) -> PyResult<()> {
    let state = state::active(roster.py())?;
    if !state.is_none() {
        state.call_method1("record_mcp_connection_status", (roster,))?;
    }
    Ok(())
}

#[pyfunction]
fn note_exit_reason(reason: &Obj<'_>) -> PyResult<()> {
    let state = state::active(reason.py())?;
    if !state.is_none() && state.getattr("scan_ended_exit_reason")?.is_none() {
        state.setattr("scan_ended_exit_reason", reason)?;
    }
    Ok(())
}

#[test]
fn roster_excludes_private_attributes() -> PyResult<()> {
    Python::attach(|py| {
        let namespace = py.import("types")?.getattr("SimpleNamespace")?;
        let item = namespace.call0()?;
        for name in ["name", "provider", "tool_count", "dead", "state", "private"] {
            item.setattr(name, name)?;
        }
        let registry = namespace.call0()?;
        let rows = PyList::new(py, [item])?;
        registry.setattr("statuses", rows.getattr("copy")?)?;
        let result = mcp_roster_payload(&registry)?;
        assert_eq!(result[0].len(), 5);
        assert!(!result[0].contains("private")?);
        Ok(())
    })
}
