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
