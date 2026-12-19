//! Stable schema for local run snapshots. Only persisted fields are copied.
//! Locks, tasks and live connections never enter the JSON representation.
use super::*;

const MAPS: [&str; 8] = [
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
