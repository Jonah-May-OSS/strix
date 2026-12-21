//! Local JSON snapshots and bounded views of saved text and images.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

mod approval;
mod approval_judge;
mod approval_queue;
mod approval_review;
#[path = "../../async_lock.rs"]
mod async_lock;
#[path = "../../await_sdk.rs"]
mod await_sdk;
mod budget_state;
mod document_keys;
mod documents;
mod images;
mod inventory;
mod ledger;
mod mirror;
mod notes;
mod preview;
mod review_lifecycle;
mod review_paths;
mod session_records;
mod sessions;
mod snapshot;
mod todos;
mod transactions;
mod views;
mod workspace;

type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;

/// Called with the SDK lock held. A SQLite connection's own context
/// manager ends transactions but does not close the handle.
#[pyfunction]
fn session_connection<'p>(session: &Obj<'p>) -> PyResult<Obj<'p>> {
    if session.getattr("_closed")?.is_truthy()? {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "SQLiteSession is closed",
        ));
    }
    let py = session.py();
    let context = py.import("contextlib")?;
    if session.getattr("_is_memory_db")?.is_truthy()? {
        return context.call_method1("nullcontext", (session.getattr("_shared_connection")?,));
    }
    let options = PyDict::new(py);
    options.set_item("check_same_thread", false)?;
    let path = session.getattr("db_path")?.str()?;
    let conn = py
        .import("sqlite3")?
        .call_method("connect", (path,), Some(&options))?;
    context.call_method1("closing", (conn,))
}

#[test]
fn borrowed_connections_survive_exit_and_closed_sessions_fail() -> PyResult<()> {
    Python::attach(|py| {
        let session = py.import("types")?.call_method0("SimpleNamespace")?;
        session.setattr("_closed", false)?;
        session.setattr("_is_memory_db", true)?;
        let shared = py
            .import("sqlite3")?
            .call_method1("connect", (":memory:",))?;
        session.setattr("_shared_connection", &shared)?;
        let context = session_connection(&session)?;
        assert!(context.call_method0("__enter__")?.is(&shared));
        context.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        shared.call_method1("execute", ("SELECT 1",))?;
        shared.call_method0("close")?;
        session.setattr("_closed", true)?;
        assert!(session_connection(&session)
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyRuntimeError>(py));
        Ok(())
    })
}

fn write_snapshot(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    // Keep the previous version until all bytes are written. A failed
    // persist drops the temporary file, including after a rename error.
    let mut tmp = tempfile::Builder::new()
        .prefix(".snapshot-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    tmp.write_all(data)?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[pyfunction]
fn save_records(path: PathBuf, records: &Dict<'_>) -> PyResult<()> {
    let payload = json_text(records)?;
    records
        .py()
        .detach(move || write_snapshot(&path, payload.as_bytes()))?;
    Ok(())
}

/// The entire operation, including encoding large replies, runs on the
/// caller's worker thread rather than on the async event loop.
#[pyfunction(signature=(operation,/,*args,**kwargs))]
fn render_record(
    operation: &Obj<'_>,
    args: &Bound<'_, pyo3::types::PyTuple>,
    kwargs: Option<&Dict<'_>>,
) -> PyResult<String> {
    json_text(&operation.call(args, kwargs)?)
}

fn json_text(records: &Obj<'_>) -> PyResult<String> {
    let py = records.py();
    let options = PyDict::new(py);
    options.set_item("ensure_ascii", false)?;
    options.set_item("default", py.get_type::<PyString>())?;
    py.import("json")?
        .call_method("dumps", (records,), Some(&options))?
        .extract()
}

fn rows<'p>(data: &Dict<'p>) -> PyResult<Dict<'p>> {
    let out = PyDict::new(data.py());
    for (id, row) in data.iter() {
        if id.is_instance_of::<PyString>() && row.is_instance_of::<PyDict>() {
            out.set_item(id, row)?;
        }
    }
    Ok(out)
}

#[pyfunction(signature=(path, *, grouped=false))]
fn load_records(py: Python<'_>, path: PathBuf, grouped: bool) -> PyResult<Option<Dict<'_>>> {
    let raw = match py.detach(move || fs::read_to_string(path)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parsed = py.import("json")?.call_method1("loads", (raw,))?;
    let Ok(data) = parsed.cast::<PyDict>() else {
        return Ok(None);
    };
    let records = rows(data)?;
    if !grouped {
        return Ok(Some(records));
    }
    let groups = PyDict::new(py);
    for (key, bucket) in records.iter() {
        let cleaned = rows(bucket.cast::<PyDict>()?)?;
        if !cleaned.is_empty() {
            groups.set_item(key, cleaned)?;
        }
    }
    Ok(Some(groups))
}

fn failure_result<'p>(py: Python<'p>, message: &str) -> PyResult<Dict<'p>> {
    let out = PyDict::new(py);
    out.set_item("success", false)?;
    out.set_item("error", message)?;
    Ok(out)
}

#[pymodule(gil_used = true)]
fn storage(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(load_records, m)?)?;
    m.add_function(wrap_pyfunction!(save_records, m)?)?;
    m.add_function(wrap_pyfunction!(approval::approval_summary, m)?)?;
    m.add_function(wrap_pyfunction!(approval::approval_text, m)?)?;
    m.add_function(wrap_pyfunction!(approval::parse_approval, m)?)?;
    m.add_function(wrap_pyfunction!(approval::emit_approval, m)?)?;
    m.add_function(wrap_pyfunction!(approval::pending_approvals, m)?)?;
    m.add("LLM_SYSTEM_PROMPT", approval_review::LLM_SYSTEM_PROMPT)?;
    m.add(
        "PREFILTER_INSTRUCTIONS",
        approval_review::PREFILTER_INSTRUCTIONS,
    )?;
    m.add_function(wrap_pyfunction!(approval_review::build_execution_facts, m)?)?;
    m.add_function(wrap_pyfunction!(approval_review::approval_state, m)?)?;
    m.add_function(wrap_pyfunction!(approval_review::approval_files, m)?)?;
    session_records::register(m)?;
    m.add_class::<budget_state::BudgetState>()?;
    m.add_function(wrap_pyfunction!(budget_state::enforce_budget_stop, m)?)?;
    m.add_function(wrap_pyfunction!(approval_judge::judge_approval, m)?)?;
    m.add_function(wrap_pyfunction!(approval_judge::evaluate_approval, m)?)?;
    document_keys::register(m)?;
    m.add_function(wrap_pyfunction!(documents::validate_document, m)?)?;
    m.add_function(wrap_pyfunction!(review_lifecycle::review_context, m)?)?;
    m.add_function(wrap_pyfunction!(review_lifecycle::check_action, m)?)?;
    m.add_function(wrap_pyfunction!(review_lifecycle::review_arguments, m)?)?;
    approval_queue::register(m)?;
    m.add_class::<review_paths::ReviewFiles>()?;
    m.add_function(wrap_pyfunction!(review_paths::script_paths, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::run_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::decode_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::restore_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::graph_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::status_rows, m)?)?;
    sessions::register(m)?;
    m.add_function(wrap_pyfunction!(session_connection, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::host_identity_env, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::build_manifest_entries, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::build_extra_file_archive, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::source_mounts, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::source_directories, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::source_roots, m)?)?;
    m.add_function(wrap_pyfunction!(workspace::validate_workspace_file, m)?)?;
    m.add_class::<transactions::RecordMirror>()?;
    m.add_function(wrap_pyfunction!(render_record, m)?)?;
    images::register(m)?;
    ledger::register(m)?;
    notes::register(m)?;
    m.add_function(wrap_pyfunction!(mirror::restore_inventory, m)?)?;
    m.add_function(wrap_pyfunction!(mirror::restore_records, m)?)?;
    m.add_function(wrap_pyfunction!(mirror::persist_records, m)?)?;
    todos::register(m)?;
    views::register(m)?;
    preview::register(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_replace_and_filter_without_leaving_temp_files() -> PyResult<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nested").join("todos.json");
        write_snapshot(&path, b"{}")?;
        write_snapshot(
            &path,
            br#"{"a":{"ok":{"name":"hi"},"bad":false},"b":{},"c":null}"#,
        )?;
        Python::attach(|py| -> PyResult<()> {
            let data = load_records(py, path.clone(), true)?.unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data.get_item("a")?.unwrap().len()?, 1);
            save_records(path.clone(), &data)?;
            assert!(load_records(py, path.clone(), true)?.unwrap().eq(data)?);
            Ok(())
        })?;
        assert!(write_snapshot(path.parent().unwrap(), b"bad").is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        assert_eq!(fs::read_dir(path.parent().unwrap())?.count(), 1);
        Ok(())
    }
}
