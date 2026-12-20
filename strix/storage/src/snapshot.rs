//! Stable schema for local run snapshots. Only persisted fields are copied.
//! Locks, tasks and live connections never enter the JSON representation.
use super::*;

pub(super) const MAPS: [&str; 8] = [
    "statuses",
    "parent_of",
    "names",
    "pending_counts",
    "errors",
    "recovery_counts",
    "idle_resume_counts",
    "wait_kinds",
];
const FLAGS: [&str; 5] = [
    "budget_stopped",
    "reserve_stopped",
    "budget_paused",
    "operator_paused",
    "operator_hold",
];
const TEXT: [&str; 2] = ["pause_reason", "pause_detail"];

fn copy_metadata<'p>(source: &Obj<'p>) -> PyResult<Dict<'p>> {
    let out = PyDict::new(source.py());
    for (key, value) in source.cast::<PyDict>()?.iter() {
        out.set_item(key, value.cast::<PyDict>()?.copy()?)?;
    }
    Ok(out)
}

fn messages<'p>(rows: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(rows.py());
    for row in rows.try_iter()? {
        if let Ok(value) = row?.cast::<PyDict>() {
            out.append(value.copy()?)?;
        }
    }
    Ok(out)
}

#[pyfunction]
pub(super) fn run_snapshot<'p>(source: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = source.py();
    let out = PyDict::new(py);
    for name in MAPS {
        out.set_item(name, source.getattr(name)?.cast::<PyDict>()?.copy()?)?;
    }
    out.set_item("metadata", copy_metadata(&source.getattr("metadata")?)?)?;
    let mailboxes = PyDict::new(py);
    for (key, runtime) in source.getattr("runtimes")?.cast::<PyDict>()?.iter() {
        let rows = runtime.getattr("mailbox")?;
        if rows.is_truthy()? {
            mailboxes.set_item(key, messages(&rows)?)?;
        }
    }
    out.set_item("mailboxes", mailboxes)?;
    for key in FLAGS.into_iter().chain(TEXT) {
        out.set_item(key, source.getattr(format!("_{key}"))?)?;
    }
    Ok(out)
}

/// Decode into detached data before the owner modifies any live fields.
/// Old snapshots predate pause reasons and the separate operator hold bit.
#[pyfunction]
pub(super) fn decode_snapshot<'p>(snap: &Dict<'p>) -> PyResult<Dict<'p>> {
    let py = snap.py();
    let out = PyDict::new(py);
    for key in MAPS {
        let value = match snap.get_item(key)? {
            Some(v) => py.get_type::<PyDict>().call1((v,))?,
            None => PyDict::new(py).into_any(),
        };
        out.set_item(key, value)?;
    }
    let metadata = snap.call_method1("get", ("metadata", PyDict::new(py)))?;
    out.set_item("metadata", copy_metadata(&metadata)?)?;
    let mailboxes = PyDict::new(py);
    if let Some(raw) = snap
        .get_item("mailboxes")?
        .and_then(|v| v.cast_into::<PyDict>().ok())
    {
        for (key, rows) in raw.iter() {
            if rows.is_instance_of::<PyList>() {
                mailboxes.set_item(key, messages(&rows)?)?;
            }
        }
    }
    out.set_item("mailboxes", mailboxes)?;
    for key in TEXT {
        let value = snap
            .get_item(key)?
            .filter(|v| v.is_instance_of::<PyString>());
        out.set_item(key, value)?;
    }
    for key in FLAGS {
        let value = match snap.get_item(key)? {
            Some(value) => value.is_truthy()?,
            None if key == "operator_hold" => {
                snap.call_method1("get", ("operator_paused",))?
                    .is_truthy()?
                    && out.as_any().get_item("pause_reason")?.is_none()
            }
            None => false,
        };
        out.set_item(key, value)?;
    }
    Ok(out)
}

#[test]
fn legacy_pause_and_mailbox_data_are_isolated() -> PyResult<()> {
    Python::attach(|py| {
        let snap = PyDict::new(py);
        snap.set_item("operator_paused", true)?;
        let mail = PyDict::new(py);
        let item = PyDict::new(py);
        let rows = PyList::empty(py);
        rows.append(&item)?;
        rows.append("bad row")?;
        mail.set_item("a", rows)?;
        snap.set_item("mailboxes", mail)?;
        let decoded = decode_snapshot(&snap)?;
        assert!(decoded.as_any().get_item("operator_hold")?.is_truthy()?);
        let saved = decoded.as_any().get_item("mailboxes")?.get_item("a")?;
        assert_eq!(saved.len()?, 1);
        item.set_item("changed", true)?;
        assert!(!saved.get_item(0)?.contains("changed")?);
        snap.set_item("pause_reason", "limit")?;
        assert!(!decode_snapshot(&snap)?
            .as_any()
            .get_item("operator_hold")?
            .is_truthy()?);
        Ok(())
    })
}

/// Apply only the fields recognized by the snapshot schema. The caller owns
/// the async lock, runtime creation, and mailbox delivery.
#[pyfunction]
pub(super) fn restore_snapshot<'p>(source: &Obj<'p>, snapshot: &Dict<'p>) -> PyResult<Dict<'p>> {
    let data = decode_snapshot(snapshot)?;
    let fields = data.as_any();
    for key in MAPS.into_iter().chain(["metadata"]) {
        source.setattr(key, fields.get_item(key)?)?;
    }
    for key in FLAGS.into_iter().chain(TEXT) {
        source.setattr(format!("_{key}"), fields.get_item(key)?)?;
    }
    Ok(fields.get_item("mailboxes")?.cast_into()?)
}

#[pyfunction]
pub(super) fn graph_snapshot<'p>(source: &Obj<'p>) -> PyResult<Bound<'p, pyo3::types::PyTuple>> {
    let mut copies = Vec::with_capacity(4);
    for name in ["parent_of", "statuses", "names", "errors"] {
        copies.push(source.getattr(name)?.cast::<PyDict>()?.copy()?);
    }
    pyo3::types::PyTuple::new(source.py(), copies)
}

#[pyfunction]
pub(super) fn status_rows<'p>(
    source: &Obj<'p>,
    exclude: &str,
    active: &Obj<'p>,
) -> PyResult<Vec<Dict<'p>>> {
    let names = source.getattr("names")?;
    let parents = source.getattr("parent_of")?;
    let mut rows = Vec::new();
    for (key, status) in source.getattr("statuses")?.cast::<PyDict>()?.iter() {
        if key.eq(exclude)? || !active.contains(&status)? {
            continue;
        }
        let row = PyDict::new(source.py());
        row.set_item("agent_id", &key)?;
        row.set_item("name", names.call_method1("get", (&key, &key))?)?;
        row.set_item("status", status)?;
        row.set_item("parent_id", parents.call_method1("get", (&key,))?)?;
        rows.push(row);
    }
    Ok(rows)
}

#[test]
fn restored_views_exclude_unrecognized_fields_and_do_not_alias_live_state() -> PyResult<()> {
    Python::attach(|py| {
        let source = py.import("types")?.call_method0("SimpleNamespace")?;
        let snapshot = PyDict::new(py);
        let statuses = PyDict::new(py);
        for (id, status) in [("a", "waiting"), ("b", "waiting"), ("c", "completed")] {
            statuses.set_item(id, status)?;
        }
        snapshot.set_item("statuses", &statuses)?;
        snapshot.set_item("unrecognized", true)?;
        assert!(restore_snapshot(&source, &snapshot)?.is_empty());
        assert!(!source.hasattr("unrecognized")?);
        let view = graph_snapshot(&source)?;
        let rows = status_rows(&source, "a", PyList::new(py, ["waiting"])?.as_any())?;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].as_any().get_item("name")?.eq("b")?);
        source.getattr("statuses")?.call_method0("clear")?;
        assert_eq!(view.get_item(1)?.len()?, 3);
        assert_eq!(statuses.len(), 3);
        Ok(())
    })
}
