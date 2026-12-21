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
    m.add_class::<ConnectionView>()?;
    m.add_function(wrap_pyfunction!(without_images, m)?)?;
    m.add_function(wrap_pyfunction!(result_to_tool_output, m)?)?;
    m.add_function(wrap_pyfunction!(errored_tool_output, m)?)?;
    m.add_function(wrap_pyfunction!(resolve_mcp_call, m)?)?;
    client_records(m)?;
    connection_record(m)?;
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
    let request = PyList::empty(py);
    request.append(("config", "McpConnectionConfig"))?;
    for (name, ty) in [
        ("provider", "str | None"),
        ("result_transform", "ResultTransform | None"),
        ("purpose", "str | None"),
        (
            "refresh_token",
            "Callable[[], Awaitable[str | None]] | None",
        ),
    ] {
        let field = PyDict::new(py);
        field.set_item("default", py.None())?;
        field.set_item("repr", name != "refresh_token")?;
        request.append((name, ty, dc.call_method("field", (), Some(&field))?))?;
    }
    let cls = dc.call_method(
        "make_dataclass",
        ("McpConnectionRequest", request),
        Some(&opts),
    )?;
    cls.setattr("__module__", "strix.tools.mcp.registry")?;
    cls.setattr(
        "__doc__",
        "Immutable connection metadata. The optional token refresh callback is excluded from repr.",
    )?;
    m.add("McpConnectionRequest", cls)?;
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

/// The SDK owns tasks and callbacks. Keep them in the Python object graph
/// for cycle collection. Only explicitly public fields can enter repr.
fn connection_record(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let dc = py.import("dataclasses")?;
    let fields = PyList::empty(py);
    fields.append(("name", "str"))?;
    for (name, ty) in [
        ("connection_config", "McpConnectionConfig | None"),
        ("session", "SupervisedMcpSession | None"),
        ("purpose", "str | None"),
        ("tool_count", "int"),
        ("result_transform", "ResultTransform | None"),
        ("provider", "str | None"),
        (
            "refresh_token",
            "Callable[[], Awaitable[str | None]] | None",
        ),
        ("state", "McpConnectionState"),
        ("_catalog", "list[Any] | None"),
        ("_connect_task", "asyncio.Task[SupervisedMcpSession] | None"),
        ("_catalog_task", "asyncio.Task[list[Any]] | None"),
        ("_retry_after", "float"),
        ("_status_sink", "Callable[[], None] | None"),
    ] {
        let opts = PyDict::new(py);
        opts.set_item(
            "repr",
            matches!(
                name,
                "purpose" | "tool_count" | "result_transform" | "provider" | "state"
            ),
        )?;
        match name {
            "state" => opts.set_item("default", "configured")?,
            "tool_count" => opts.set_item("default", 0)?,
            "_retry_after" => opts.set_item("default", 0.0)?,
            _ => opts.set_item("default", py.None())?,
        }
        fields.append((name, ty, dc.call_method("field", (), Some(&opts))?))?;
    }
    let opts = PyDict::new(py);
    opts.set_item("bases", (py.get_type::<ConnectionView>(),))?;
    opts.set_item("module", "dataclasses")?;
    let cls = dc.call_method("make_dataclass", ("ConnectionRecord", fields), Some(&opts))?;
    cls.setattr("__module__", m.name()?)?;
    m.add("ConnectionRecord", cls)
}

// Keep tuple unpacking, keyword construction, default notes and pickle paths
// compatible with clients that consume the connection summary.
fn client_records(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let typing = py.import("typing")?;
    for (name, fields) in [
        (
            "ConnectedMcpServer",
            &[
                ("session", "SupervisedMcpSession"),
                ("name", "str"),
                ("tool_count", "int"),
                ("notes", "str | None"),
            ][..],
        ),
        (
            "BuiltMcpServer",
            &[
                ("server", "MCPServer"),
                ("recorder", "HttpStatusRecorder | None"),
            ][..],
        ),
    ] {
        let class = typing.call_method1(
            "NamedTuple",
            (name, PyList::new(py, fields.iter().copied())?),
        )?;
        class.setattr("__module__", "strix.tools.mcp.client")?;
        if name == "ConnectedMcpServer" {
            class
                .getattr("__new__")?
                .setattr("__defaults__", (py.None(),))?;
            class
                .getattr("_field_defaults")?
                .set_item("notes", py.None())?;
        }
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

/// Keep transport references on the GC-visible Python dataclass. Only
/// the public status projection above is suitable for logging or rendering.
#[pyclass(subclass, module = "strix.tools.mcp.naming")]
struct ConnectionView;

fn session_field<'p>(owner: &Bound<'p, ConnectionView>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    let session = owner.getattr("session")?;
    if session.is_none() {
        return Ok(session);
    }
    session.getattr(name)
}

#[pymethods]
impl ConnectionView {
    #[new]
    #[pyo3(signature=(*_args,**_kwargs))]
    fn new(_args: &Bound<'_, pyo3::types::PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        Self
    }

    #[getter]
    fn server<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyAny>> {
        session_field(slf, "server")
    }
    /// Private configuration may contain credentials.
    #[getter]
    fn config<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyAny>> {
        let config = slf.getattr("connection_config")?;
        if !config.is_none() {
            return Ok(config);
        }
        session_field(slf, "config")
    }
    #[getter]
    fn active_tools<'p>(slf: &Bound<'p, Self>) -> PyResult<Bound<'p, PyAny>> {
        let config = Self::config(slf)?;
        let frozen = slf.py().import("builtins")?.getattr("frozenset")?;
        if config.is_none() {
            return frozen.call0();
        }
        frozen.call1((config.getattr("active_tools")?,))
    }

    fn set_status_sink(slf: &Bound<'_, Self>, sink: &Bound<'_, PyAny>) -> PyResult<()> {
        slf.setattr("_status_sink", sink)?;
        let session = slf.getattr("session")?;
        if !session.is_none() {
            session.call_method1("set_on_dead", (slf.getattr("_on_dead")?,))?;
        }
        Ok(())
    }

    fn _set_state(slf: &Bound<'_, Self>, state: &str) -> PyResult<()> {
        if slf.getattr("state")?.eq(state)? {
            return Ok(());
        }
        slf.setattr("state", state)?;
        let sink = slf.getattr("_status_sink")?;
        if !sink.is_none() {
            sink.call0()?;
        }
        Ok(())
    }

    fn _on_dead(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        for name in ["session", "_catalog", "_catalog_task"] {
            slf.setattr(name, py.None())?;
        }
        let api = py.import("strix.tools.mcp.registry")?;
        let now = api.getattr("time")?.call_method0("monotonic")?;
        slf.setattr(
            "_retry_after",
            now.add(api.getattr("_RETRY_DELAY_SECONDS")?)?,
        )?;
        Self::_set_state(slf, "unavailable")
    }

    /// Cancel both tasks before joining either. A failed task cannot
    /// prevent the other one from being observed and released.
    async fn _cancel_initialization(slf: Py<Self>) -> PyResult<()> {
        let tasks = Python::attach(|py| -> PyResult<_> {
            let mut tasks = Vec::new();
            for name in ["_catalog_task", "_connect_task"] {
                let task = slf.getattr(py, name)?;
                if !task.is_none(py) {
                    tasks.push(task);
                }
            }
            for task in &tasks {
                task.call_method0(py, "cancel")?;
            }
            Ok(tasks)
        })?;
        for task in tasks {
            let _ = crate::await_sdk::wait(task).await;
        }
        Python::attach(|py| {
            slf.setattr(py, "_catalog_task", py.None())?;
            slf.setattr(py, "_connect_task", py.None())
        })
    }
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

    /// Store an inert record. Keep private handles on the GC-visible
    /// record and expose only the existing allowlisted roster fields.
    fn register<'p>(
        slf: &Bound<'p, Self>,
        request: &Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        let py = slf.py();
        let config = request.getattr("config")?;
        let purpose = request.getattr("purpose")?;
        let fields = PyDict::new(py);
        fields.set_item("name", config.getattr("name")?)?;
        fields.set_item("connection_config", &config)?;
        fields.set_item(
            "purpose",
            if purpose.is_truthy()? {
                purpose
            } else {
                config.getattr("notes")?
            },
        )?;
        for key in ["result_transform", "provider", "refresh_token"] {
            fields.set_item(key, request.getattr(key)?)?;
        }
        let entry = py.import("strix.tools.mcp.registry")?.call_method(
            "McpConnectionEntry",
            (),
            Some(&fields),
        )?;
        Self::_store_entry(slf, &entry)
    }

    fn _store_entry<'p>(
        slf: &Bound<'p, Self>,
        entry: &Bound<'p, PyAny>,
    ) -> PyResult<Bound<'p, PyAny>> {
        entry.call_method1("set_status_sink", (slf.getattr("_status_sink")?,))?;
        slf.getattr("_entries")?
            .set_item(entry.getattr("name")?, entry)?;
        Ok(entry.clone())
    }

    fn _init_registry(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        slf.setattr("_entries", PyDict::new(py))?;
        slf.setattr("_status_sink", py.None())?;
        slf.setattr("_warmup_task", py.None())
    }

    fn get<'p>(slf: &Bound<'p, Self>, name: &str) -> PyResult<Bound<'p, PyAny>> {
        slf.getattr("_entries")?.call_method1("get", (name,))
    }
    fn names(slf: &Bound<'_, Self>) -> PyResult<Vec<String>> {
        slf.getattr("_entries")?.cast::<PyDict>()?.keys().extract()
    }
    /// Removing metadata does not transfer responsibility for closing sessions.
    fn clear(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.getattr("_entries")?.cast::<PyDict>()?.clear();
        Ok(())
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

/// Remove image payloads on a copy. Other content blocks retain their identity.
#[pyfunction]
fn without_images<'p>(result: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyAny>> {
    let py = result.py();
    let blocks = PyList::empty(py);
    for item in result.getattr("content")?.try_iter()? {
        let item = item?;
        if item.getattr("type")?.eq("image")? {
            let fields = PyDict::new(py);
            fields.set_item("type", "text")?;
            fields.set_item(
                "text",
                format!(
                    "[{} image omitted: this model cannot view images]",
                    item.getattr("mimeType")?
                ),
            )?;
            blocks.append(py.import("mcp.types")?.call_method(
                "TextContent",
                (),
                Some(&fields),
            )?)?;
        } else {
            blocks.append(item)?;
        }
    }
    let patch = PyDict::new(py);
    patch.set_item("content", blocks)?;
    let opts = PyDict::new(py);
    opts.set_item("update", patch)?;
    result.call_method("model_copy", (), Some(&opts))
}

/// Match the SDK's structured JSON, single block and multiple block shapes.
#[pyfunction]
fn result_to_tool_output<'p>(
    server: &Bound<'p, PyAny>,
    result: &Bound<'p, PyAny>,
) -> PyResult<Bound<'p, PyAny>> {
    let py = result.py();
    if py
        .import("builtins")?
        .call_method1("getattr", (server, "use_structured_content", false))?
        .is_truthy()?
    {
        let data = result.getattr("structuredContent")?;
        if data.is_truthy()? {
            return py.import("json")?.call_method1("dumps", (data,));
        }
    }
    let rows = PyList::empty(py);
    for item in result.getattr("content")?.try_iter()? {
        let item = item?;
        let kind = item.getattr("type")?;
        let row = PyDict::new(py);
        if kind.eq("image")? {
            row.set_item("type", "image")?;
            row.set_item(
                "image_url",
                format!(
                    "data:{};base64,{}",
                    item.getattr("mimeType")?,
                    item.getattr("data")?
                ),
            )?;
        } else {
            row.set_item("type", "text")?;
            if kind.eq("text")? {
                row.set_item("text", item.getattr("text")?)?;
            } else {
                let opts = PyDict::new(py);
                opts.set_item("mode", "json")?;
                row.set_item(
                    "text",
                    item.call_method("model_dump", (), Some(&opts))?.str()?,
                )?;
            }
        }
        rows.append(row)?;
    }
    if rows.len() == 1 {
        rows.get_item(0)
    } else {
        Ok(rows.into_any())
    }
}

/// Both display clients look for a top-level success flag on failed results.
#[pyfunction]
fn errored_tool_output<'p>(tool_output: &Bound<'p, PyAny>) -> PyResult<Bound<'p, PyDict>> {
    if let Ok(original) = tool_output.cast::<PyDict>() {
        let row = original.copy()?;
        row.set_item("success", false)?;
        return Ok(row);
    }
    let row = PyDict::new(tool_output.py());
    row.set_item("success", false)?;
    row.set_item("content", tool_output)?;
    Ok(row)
}

#[test]
fn error_projection_preserves_content_and_leaves_the_original_untouched() -> PyResult<()> {
    Python::attach(|py| {
        let row = PyDict::new(py);
        row.set_item("success", true)?;
        row.set_item("text", "example")?;
        let copy = errored_tool_output(&row)?;
        assert!(!copy.get_item("success")?.unwrap().is_truthy()?);
        assert!(row.get_item("success")?.unwrap().is_truthy()?);
        let rows = PyList::new(py, [row])?;
        assert!(errored_tool_output(&rows)?
            .get_item("content")?
            .unwrap()
            .is(&rows));
        Ok(())
    })
}

#[test]
fn connection_sink_only_observes_changes() -> PyResult<()> {
    Python::attach(|py| {
        let base = py.get_type::<ConnectionView>();
        let owner = base
            .get_type()
            .call1(("Fake", (&base,), PyDict::new(py)))?
            .call0()?;
        let sink = py.import("unittest.mock")?.getattr("Mock")?.call0()?;
        owner.setattr("session", py.None())?;
        owner.setattr("state", "ready")?;
        owner.call_method1("set_status_sink", (&sink,))?;
        for state in ["ready", "unavailable", "unavailable"] {
            owner.call_method1("_set_state", (state,))?;
        }
        sink.call_method0("assert_called_once")?;
        assert!(owner.getattr("state")?.eq("unavailable")?);
        Ok(())
    })
}

#[test]
fn private_session_and_callbacks_never_enter_record_repr() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "naming")?;
        connection_record(&m)?;
        let opts = PyDict::new(py);
        for field in [
            "connection_config",
            "refresh_token",
            "session",
            "_catalog",
            "_status_sink",
        ] {
            opts.set_item(field, "SECRET")?;
        }
        let entry = m.call_method("ConnectionRecord", ("local",), Some(&opts))?;
        assert!(!entry.repr()?.to_string().contains("SECRET"));
        assert!(entry.getattr("state")?.eq("configured")?);
        assert!(entry.getattr("tool_count")?.eq(0)?);
        assert!(entry.getattr("session")?.eq("SECRET")?);
        Ok(())
    })
}

#[test]
fn connection_summary_has_optional_notes_and_stable_tuple_layout() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "naming")?;
        client_records(&m)?;
        let cls = m.getattr("ConnectedMcpServer")?;
        let record = cls.call1((py.None(), "local", 4))?;
        assert!(record.eq((py.None(), "local", 4, py.None()))?);
        assert!(cls.getattr("_field_defaults")?.get_item("notes")?.is_none());
        assert!(cls.getattr("__module__")?.eq("strix.tools.mcp.client")?);
        Ok(())
    })
}
