//! Local object inventory export. Keep the spreadsheet guard in the existing
//! report writer and bound attribute names and values by Unicode code points.
use super::*;
use pyo3::types::{PySlice, PyString};
use std::{fs::OpenOptions, io::Write, path::PathBuf};

const HEADER: &str = "identifier,kind,source,created_at,agent,details\r\n";
const SENSITIVE: &str = "pass|pwd|secret|token|key|credential|cookie|session|auth|otp|signature";

fn json_text<'p>(value: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = value.py();
    py.import("json")?
        .call_method("dumps", (value,), Some(&dict!(py,"ensure_ascii"=>false)))
}

#[pyfunction]
fn clean_object_details<'p>(details: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = details.py();
    let clean = PyDict::new(py);
    let Ok(fields) = details.cast::<PyDict>() else {
        return Ok(clean);
    };
    let re = py.import("re")?;
    let sensitive = re.call_method1("compile", (SENSITIVE, re.getattr("IGNORECASE")?))?;
    let limit = PySlice::new(py, 0, 300, 1);
    for (name, value) in fields.iter() {
        if clean.len() >= 20 {
            break;
        }
        if !name.is_instance_of::<PyString>()
            || value.is_none()
            || !sensitive.call_method1("search", (&name,))?.is_none()
        {
            continue;
        }
        let text = if value.is_instance_of::<PyDict>() || value.is_instance_of::<PyList>() {
            json_text(&value)?
        } else {
            value.str()?.into_any()
        };
        if text.call_method0("strip")?.is_truthy()? {
            clean.set_item(
                name.call_method0("strip")?.get_item(&limit)?,
                text.get_item(&limit)?,
            )?;
        }
    }
    Ok(clean)
}

fn append(path: PathBuf, row: String) -> std::io::Result<()> {
    let mut file = OpenOptions::new().append(true).create(true).open(path)?;
    if file.metadata()?.len() == 0 {
        file.write_all(HEADER.as_bytes())?;
    }
    file.write_all(row.as_bytes())
}

/// Called under the inventory lock, including header detection and write.
#[pyfunction]
fn append_object_csv(path: PathBuf, identifier: &Obj<'_>, entry: &Dict<'_>) -> PyResult<()> {
    let py = entry.py();
    let details = field(entry, "details")?;
    let agent = field(entry, "agent_name")?;
    let empty = PyString::new(py, "").into_any();
    let fields = PyTuple::new(
        py,
        [
            identifier.clone(),
            entry.as_any().get_item("kind")?,
            entry.as_any().get_item("source")?,
            entry.as_any().get_item("created_at")?,
            if agent.is_truthy()? {
                agent
            } else {
                empty.clone()
            },
            if details.is_truthy()? {
                json_text(&details)?
            } else {
                empty
            },
        ],
    )?;
    let row = writer::object_csv_row(&fields)?;
    py.detach(move || append(path, row))?;
    Ok(())
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(clean_object_details, m)?)?;
    m.add_function(wrap_pyfunction!(append_object_csv, m)?)
}

#[test]
fn exported_attributes_are_filtered_before_the_limit() -> PyResult<()> {
    Python::attach(|py| {
        let values = PyDict::new(py);
        for name in ["apiKey", "PASSWORD", "sessionId", "signature"] {
            values.set_item(name, "private")?;
        }
        for i in 0..25 {
            values.set_item(format!(" label{i} "), "🦉".repeat(320))?;
        }
        let clean = clean_object_details(&values)?;
        assert_eq!(clean.len(), 20);
        assert!(!clean.contains("apiKey")?);
        assert_eq!(clean.get_item("label19")?.unwrap().len()?, 300);
        Ok(())
    })
}
