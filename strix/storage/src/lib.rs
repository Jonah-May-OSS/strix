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
mod images;
mod ledger;
mod mirror;
mod notes;
mod preview;
mod snapshot;
mod todos;
mod views;

type Obj<'p> = Bound<'p, PyAny>;
type Dict<'p> = Bound<'p, PyDict>;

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
    let py = records.py();
    let options = PyDict::new(py);
    options.set_item("ensure_ascii", false)?;
    options.set_item("default", py.get_type::<PyString>())?;
    let payload: String = py
        .import("json")?
        .call_method("dumps", (records,), Some(&options))?
        .extract()?;
    py.detach(move || write_snapshot(&path, payload.as_bytes()))?;
    Ok(())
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
    m.add_function(wrap_pyfunction!(snapshot::run_snapshot, m)?)?;
    m.add_function(wrap_pyfunction!(snapshot::decode_snapshot, m)?)?;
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
