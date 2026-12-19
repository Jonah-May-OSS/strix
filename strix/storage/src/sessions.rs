//! Plan local SDK writes against the snapshot read under the session lock.
//! Keep the original list available until the asynchronous commit succeeds.
use super::*;

#[pyfunction(pass_module)]
fn session_write_lock<'p>(m: &Bound<'p, PyModule>, session: &Obj<'p>) -> PyResult<Obj<'p>> {
    let locks = m.getattr("_session_write_locks")?;
    let lock = locks.call_method1("get", (session,))?;
    if !lock.is_none() {
        return Ok(lock);
    }
    let fresh = session.py().import("asyncio")?.call_method0("Lock")?;
    locks.call_method1("setdefault", (session, fresh))
}

#[pyfunction]
fn open_agent_session<'p>(py: Python<'p>, agent_id: &str, path: &Obj<'p>) -> PyResult<Obj<'p>> {
    let mkdir = PyDict::new(py);
    mkdir.set_item("parents", true)?;
    mkdir.set_item("exist_ok", true)?;
    path.getattr("parent")?
        .call_method("mkdir", (), Some(&mkdir))?;
    let options = PyDict::new(py);
    options.set_item("session_id", agent_id)?;
    options.set_item("db_path", path)?;
    py.import("strix.core.sessions")?
        .call_method("_PooledConnectionSession", (), Some(&options))
}

fn select_replacement<'p>(
    items: &Bound<'p, PyList>,
    replacement: Option<&Bound<'p, PyList>>,
    expected_len: Option<i64>,
    max_images: Option<i64>,
) -> PyResult<Option<Bound<'p, PyList>>> {
    if let Some(new_items) = replacement {
        if let Some(expected) = expected_len {
            if items.len() as i64 != expected {
                items
                    .py()
                    .import("logging")?
                    .call_method1("getLogger", ("strix.core.sessions",))?
                    .call_method1(
                        "warning",
                        (
                            "skipping session rewrite: expected %d items, found %d",
                            expected,
                            items.len(),
                        ),
                    )?;
                return Ok(None);
            }
        }
        return Ok(Some(new_items.clone()));
    }
    let (filtered, changed) = images::redact_images(items, max_images)?;
    Ok(changed.then_some(filtered))
}

type Write<'p> = (Bound<'p, PyList>, Bound<'p, PyList>);

#[pyfunction(signature=(items,*,replacement=None,expected_len=None,max_images=None))]
fn session_rewrite<'p>(
    items: &Obj<'p>,
    replacement: Option<&Bound<'p, PyList>>,
    expected_len: Option<i64>,
    max_images: Option<i64>,
) -> PyResult<Option<Write<'p>>> {
    let original = items
        .py()
        .get_type::<PyList>()
        .call1((items,))?
        .cast_into::<PyList>()?;
    let next = select_replacement(&original, replacement, expected_len, max_images)?;
    Ok(next.map(|value| (original, value)))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "_session_write_locks",
        m.py()
            .import("weakref")?
            .call_method0("WeakKeyDictionary")?,
    )?;
    m.add_function(wrap_pyfunction!(session_write_lock, m)?)?;
    m.add_function(wrap_pyfunction!(open_agent_session, m)?)?;
    m.add_function(wrap_pyfunction!(session_rewrite, m)?)
}

#[test]
fn stale_replacements_are_skipped_and_empty_replacements_are_valid() -> PyResult<()> {
    Python::attach(|py| {
        let before = PyList::new(py, ["first", "newer"])?;
        let after = PyList::empty(py);
        assert!(session_rewrite(&before, Some(&after), Some(1), None)?.is_none());
        let (rollback, selected) = session_rewrite(&before, Some(&after), Some(2), None)?.unwrap();
        assert!(selected.is_empty());
        before.call_method0("clear")?;
        assert_eq!(rollback.len(), 2);
        assert!(session_rewrite(&rollback, None, None, Some(0))?.is_none());
        Ok(())
    })
}
