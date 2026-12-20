//! Build immutable UI snapshots in insertion order. Never copy configuration,
//! addresses, purpose text or credentials into the public status signal.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};

// Report records keep their registry import path for pickling. Construct
// them in the loaded dataclasses module to avoid importing the SDK at startup.
pub(super) fn records(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add_class::<RegistryView>()?;
    m.add_function(wrap_pyfunction!(resolve_mcp_call, m)?)?;
    let fields = PyList::new(
        py,
        [
            ("connection", "str"),
            ("tool", "str"),
            ("provider", "str | None"),
        ],
    )?;
    let info = py
        .import("typing")?
        .call_method1("NamedTuple", ("McpCallInfo", fields))?;
    info.setattr("__module__", "strix.tools.mcp.registry")?;
    info.setattr(
        "__doc__",
        "Connection, underlying tool and optional provider for a recorded MCP event.",
    )?;
    m.add("McpCallInfo", info)?;
    let dc = py.import("dataclasses")?;
    let opts = PyDict::new(py);
    opts.set_item("frozen", true)?;
    opts.set_item("module", "dataclasses")?;
    for (name, status) in [
        ("McpConnectionSummary", false),
        ("McpConnectionStatus", true),
    ] {
        let fields = PyList::empty(py);
        fields.append(("name", "str"))?;
        if status {
            fields.append(("provider", "str | None"))?;
            fields.append(("tool_count", "int"))?;
            fields.append(("dead", "bool"))?;
            fields.append(("state", "McpConnectionState"))?;
        } else {
            fields.append(("purpose", "str | None"))?;
            fields.append(("tool_count", "int"))?;
            let defaults = PyDict::new(py);
            defaults.set_item("default", py.None())?;
            fields.append((
                "provider",
                "str | None",
                dc.call_method("field", (), Some(&defaults))?,
            ))?;
            defaults.set_item("default", "configured")?;
            fields.append((
                "state",
                "McpConnectionState",
                dc.call_method("field", (), Some(&defaults))?,
            ))?;
        }
        let class = dc.call_method("make_dataclass", (name, fields), Some(&opts))?;
        class.setattr("__module__", "strix.tools.mcp.registry")?;
        m.add(name, class)?;
    }
    Ok(())
}

#[pyfunction(signature=(entries,factory,*,status))]
pub(super) fn connection_views<'p>(
    entries: &Bound<'p, PyDict>,
    factory: &Bound<'p, PyAny>,
    status: bool,
) -> PyResult<Bound<'p, PyList>> {
    let py = entries.py();
    let views = PyList::empty(py);
    for (_, entry) in entries.iter() {
        let fields = PyDict::new(py);
        for name in ["name", "provider", "tool_count", "state"] {
            fields.set_item(name, entry.getattr(name)?)?;
        }
        if status {
            let offline = entry.getattr("state")?.eq("unavailable")?;
            let dead = if offline {
                true
            } else {
                let session = entry.getattr("session")?;
                !session.is_none() && session.getattr("is_dead")?.is_truthy()?
            };
            fields.set_item("dead", dead)?;
        } else {
            fields.set_item("purpose", entry.getattr("purpose")?)?;
        }
        views.append(factory.call((), Some(&fields))?)?;
    }
    Ok(views)
}

/// Resolve a recorded call for the viewer and tracer. The projection only
/// reads labels, never the call payload, session configuration or credentials.
#[pyfunction(signature=(tool_name,args,registry=None))]
fn resolve_mcp_call<'p>(
    tool_name: &str,
    args: &Bound<'p, PyDict>,
    registry: Option<&Bound<'p, PyAny>>,
) -> PyResult<Option<Bound<'p, PyAny>>> {
    let py = args.py();
    let api = py.import("strix.tools.mcp.registry")?;
    if !api.getattr("MCP_DISPATCH_TOOLS")?.contains(tool_name)? {
        return Ok(None);
    }
    let Some(connection) = args.get_item("connection")? else {
        return Ok(None);
    };
    if !connection.is_instance_of::<pyo3::types::PyString>() || !connection.is_truthy()? {
        return Ok(None);
    }
    let provider = if let Some(registry) = registry {
        let entry = registry.call_method1("get", (&connection,))?;
        if entry.is_none() {
            return Ok(None);
        }
        entry.getattr("provider")?
    } else {
        py.None().into_bound(py)
    };
    let tool = if api.getattr("CALL_MCP_TOOL")?.eq(tool_name)?
        || api.getattr("GET_MCP_TOOL_SCHEMA_TOOL")?.eq(tool_name)?
    {
        args.get_item("tool")?
            .filter(|v| v.is_instance_of::<pyo3::types::PyString>())
    } else {
        None
    };
    let tool = tool.unwrap_or_else(|| pyo3::types::PyString::new(py, "").into_any());
    api.call_method1("McpCallInfo", (connection, tool, provider))
        .map(Some)
}

#[pyclass(subclass, module = "strix.tools.mcp.naming")]
struct RegistryView;

fn roster<'p>(owner: &Bound<'p, RegistryView>, status: bool) -> PyResult<Bound<'p, PyList>> {
    let api = owner.py().import("strix.tools.mcp.naming")?;
    let class = if status {
        "McpConnectionStatus"
    } else {
        "McpConnectionSummary"
    };
    connection_views(
        owner.getattr("_entries")?.cast()?,
        &api.getattr(class)?,
        status,
    )
}

#[pymethods]
impl RegistryView {
    #[new]
    fn new() -> Self {
        Self
    }

    fn __len__(slf: &Bound<'_, Self>) -> PyResult<usize> {
        slf.getattr("_entries")?.len()
    }

    fn __bool__(slf: &Bound<'_, Self>) -> PyResult<bool> {
        slf.getattr("_entries")?.is_truthy()
    }

    /// Preserve the original registration order.
    fn summaries<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyList>> {
        roster(slf, false)
    }

    /// Read live health for each refresh without exposing private fields.
    fn statuses<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyList>> {
        roster(slf, true)
    }

    fn set_status_sink(slf: &Bound<'_, Self>, sink: &Bound<'_, PyAny>) -> PyResult<()> {
        slf.setattr("_status_sink", sink)?;
        for entry in slf
            .getattr("_entries")?
            .call_method0("values")?
            .try_iter()?
        {
            entry?.call_method1("set_status_sink", (sink,))?;
        }
        Ok(())
    }

    /// Stop warm-up before closing entries. Each entry retains responsibility
    /// for unwinding its transport on the original owning task.
    async fn close(slf: Py<Self>) -> PyResult<()> {
        let warm = Python::attach(|py| slf.getattr(py, "_warmup_task"))?;
        if !Python::attach(|py| warm.is_none(py)) {
            Python::attach(|py| warm.call_method0(py, "cancel"))?;
            let _ = crate::await_sdk::wait(warm).await;
            Python::attach(|py| slf.setattr(py, "_warmup_task", py.None()))?;
        }
        let join = Python::attach(|py| -> PyResult<_> {
            let entries = slf.bind(py).getattr("_entries")?;
            let jobs = entries
                .cast::<PyDict>()?
                .iter()
                .map(|(_, entry)| entry.call_method0("close"))
                .collect::<PyResult<Vec<_>>>()?;
            let opts = PyDict::new(py);
            opts.set_item("return_exceptions", true)?;
            Ok(py
                .import("asyncio")?
                .call_method("gather", pyo3::types::PyTuple::new(py, jobs)?, Some(&opts))?
                .unbind())
        })?;
        crate::await_sdk::wait(join).await?;
        Ok(())
    }
}

#[test]
fn public_view_excludes_private_fields_and_reads_live_state() -> PyResult<()> {
    Python::attach(|py| {
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let item = ns.call0()?;
        item.setattr("name", "sample")?;
        item.setattr("provider", py.None())?;
        item.setattr("tool_count", 0)?;
        item.setattr("purpose", "private")?;
        item.setattr("config", "private")?;
        item.setattr("state", "unavailable")?;
        let entries = PyDict::new(py);
        entries.set_item("sample", &item)?;
        let snapshot =
            || connection_views(&entries, py.get_type::<PyDict>().as_any(), true)?.get_item(0);
        let first = snapshot()?;
        assert_eq!(first.len()?, 5);
        assert!(!first.contains("config")? && !first.contains("purpose")?);
        item.setattr("session", py.None())?;
        item.setattr("state", "configured")?;
        assert!(!snapshot()?.get_item("dead")?.is_truthy()?);
        assert!(first.get_item("dead")?.is_truthy()?);
        Ok(())
    })
}
