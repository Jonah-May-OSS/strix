//! Restore and persist local JSON mirrors while the caller holds the store lock.
use super::*;
use pyo3::exceptions::{PyException, PyOSError};

fn log_failure(logger: &Obj<'_>, message: &str, path: &Obj<'_>, err: PyErr) -> PyResult<()> {
    let py = logger.py();
    let kwargs = PyDict::new(py);
    kwargs.set_item("exc_info", err.value(py))?;
    logger.call_method("exception", (message, path), Some(&kwargs))?;
    Ok(())
}

/// Inventory snapshots are untrusted. Restore only issued identifiers and
/// never honor a claim of privileged provenance from the JSON file.
#[pyfunction]
pub(super) fn restore_inventory(
    records: &Dict<'_>,
    path: &Obj<'_>,
    logger: &Obj<'_>,
) -> PyResult<()> {
    let py = records.py();
    records.clear();
    let data = match load_records(py, path.extract()?, false) {
        Ok(None) => return Ok(()),
        Ok(Some(data)) => data,
        Err(err) => {
            if !err.is_instance_of::<PyOSError>(py)
                && !err
                    .value(py)
                    .is_instance(&py.import("json")?.getattr("JSONDecodeError")?)?
            {
                return Err(err);
            }
            return log_failure(
                logger,
                "test_objects.json at %s is unreadable; starting empty",
                path,
                err,
            );
        }
    };
    let issued = py.import("re")?.call_method1("compile", ("[0-9@]",))?;
    for (key, value) in data.iter() {
        if !issued.call_method1("search", (&key,))?.is_none() {
            value.set_item("source", "agent")?;
            records.set_item(key, value)?;
        }
    }
    Ok(())
}

#[pyfunction(signature=(records,path,logger,*,grouped=false))]
pub(super) fn restore_records(
    records: &Dict<'_>,
    path: &Obj<'_>,
    logger: &Obj<'_>,
    grouped: bool,
) -> PyResult<()> {
    let py = records.py();
    let source = path.extract::<PathBuf>()?;
    let name = source
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    // Clear in place even when loading fails. Other references must not see
    // records from an earlier run.
    records.clear();
    let data = match load_records(py, source, grouped) {
        Ok(None) => return Ok(()),
        Ok(Some(data)) => data,
        Err(err) => {
            if !err.is_instance_of::<PyOSError>(py)
                && !err
                    .value(py)
                    .is_instance(&py.import("json")?.getattr("JSONDecodeError")?)?
            {
                return Err(err);
            }
            let empty = if name == "threat_models" {
                "no models".into()
            } else {
                format!("empty {name}")
            };
            return log_failure(
                logger,
                &format!("{name}.json at %s is unreadable; starting with {empty}"),
                path,
                err,
            );
        }
    };
    let mut count = 0;
    for (key, value) in data.iter() {
        count += if grouped { value.len()? } else { 1 };
        records.set_item(key, value)?;
    }
    if grouped {
        logger.call_method1(
            "info",
            (
                "todos hydrated from %s (%d agent(s), %d todo(s))",
                path,
                records.len(),
                count,
            ),
        )?;
    } else {
        let message = match name.as_str() {
            "notes" => "notes hydrated from %s (%d note(s))",
            "coverage" => "coverage hydrated from %s (%d entr(ies))",
            _ => "threat models hydrated from %s (%d)",
        };
        logger.call_method1("info", (message, path, count))?;
    }
    Ok(())
}

#[pyfunction]
pub(super) fn persist_records(
    records: &Dict<'_>,
    path: &Obj<'_>,
    logger: &Obj<'_>,
) -> PyResult<()> {
    if path.is_none() {
        return Ok(());
    }
    let target = path.extract::<PathBuf>()?;
    let name = target
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if let Err(err) = save_records(target, records) {
        let py = records.py();
        let message = if matches!(name.as_str(), "threat_models" | "test_objects") {
            if !err.is_instance_of::<PyOSError>(py) {
                return Err(err);
            }
            if name == "test_objects" {
                "test objects persist to %s failed".into()
            } else {
                "threat model mirror to %s failed".into()
            }
        } else {
            if !err.is_instance_of::<PyException>(py) {
                return Err(err);
            }
            format!("{name} persist to %s failed")
        };
        log_failure(logger, &message, path, err)?;
    }
    Ok(())
}

#[test]
fn missing_and_corrupt_snapshots_clear_stale_rows() -> PyResult<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("notes.json");
    Python::attach(|py| {
        let logger = py.import("unittest.mock")?.call_method0("Mock")?;
        let path = py.import("pathlib")?.call_method1("Path", (&file,))?;
        let rows = PyDict::new(py);
        rows.set_item("old", 1)?;
        restore_records(&rows, &path, &logger, false)?;
        assert!(rows.is_empty());
        logger
            .getattr("exception")?
            .call_method0("assert_not_called")?;
        fs::write(&file, "{")?;
        rows.set_item("old", 2)?;
        restore_records(&rows, &path, &logger, false)?;
        assert!(rows.is_empty());
        logger
            .getattr("exception")?
            .call_method0("assert_called_once")?;
        Ok(())
    })
}
