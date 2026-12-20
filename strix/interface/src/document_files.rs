//! Local text inputs and document staging. Copy individual documents only,
//! never the surrounding directory or unrelated files from the user's home.
use crate::api::*;
use std::collections::HashSet;

const SUBDIR: &str = "api-specs";

#[pyfunction]
fn read_target_list_file<'p>(path_str: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = path_str.py();
    if !path_str.is_truthy()? || !path_str.call_method0("strip")?.is_truthy()? {
        return Err(PyValueError::new_err(
            "--target-list path must not be empty.",
        ));
    }
    let path = py
        .import("pathlib")?
        .call_method1("Path", (path_str,))?
        .call_method0("expanduser")?;
    if !path.call_method0("is_file")?.is_truthy()? {
        return Err(PyValueError::new_err(format!(
            "Target list file '{path_str}' is not an existing file."
        )));
    }
    let source = path
        .call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8")))
        .map_err(|err| {
            let message = if err.is_instance_of::<pyo3::exceptions::PyUnicodeDecodeError>(py) {
                format!(
                    "Target list file '{path_str}' must be valid UTF-8 text: {}",
                    err.value(py)
                )
            } else if err.is_instance_of::<PyOSError>(py) {
                format!(
                    "Failed to read target list file '{path_str}': {}",
                    err.value(py)
                )
            } else {
                return err;
            };
            let error = PyValueError::new_err(message);
            error.set_cause(py, Some(err));
            error
        })?;
    let lines = PyList::empty(py);
    for item in source.call_method0("splitlines")?.try_iter()? {
        let value = item?.call_method0("strip")?;
        if value.is_truthy()? && !value.call_method1("startswith", ("#",))?.is_truthy()? {
            lines.append(value)?;
        }
    }
    if lines.is_empty() {
        return Err(PyValueError::new_err(format!(
            "Target list file '{path_str}' is empty."
        )));
    }
    Ok(lines)
}

fn staging<'p>(py: Python<'p>, folder: &str) -> PyResult<Obj<'p>> {
    let tmp = py.import("tempfile")?.call_method0("gettempdir")?;
    let dir = py
        .import("pathlib")?
        .call_method1("Path", (tmp, "strix_api_specs", folder))?;
    dir.call_method("mkdir", (), Some(&kw!(py,"parents"=>true,"exist_ok"=>true)))?;
    Ok(dir)
}

#[pyfunction]
fn write_fetched_collection(collection: &Obj<'_>, collection_uid: &Obj<'_>) -> PyResult<String> {
    let py = collection.py();
    let directory = staging(py, "fetched")?;
    let label = super::workspace::sanitize_name(collection_uid)?;
    let file = directory.call_method1("joinpath", (format!("{label}.postman_collection.json"),))?;
    let data =
        py.import("json")?
            .call_method("dumps", (collection,), Some(&kw!(py,"indent"=>2)))?;
    file.call_method("write_text", (data,), Some(&kw!(py,"encoding"=>"utf-8")))?;
    text(&file)
}

#[pyfunction]
fn stage_api_specs<'p>(targets_info: &Obj<'p>, run_name: &str) -> PyResult<Bound<'p, PyList>> {
    let py = targets_info.py();
    let result = PyList::empty(py);
    let mut specs = Vec::new();
    for row in targets_info.try_iter()? {
        let row = row?;
        if get(&row, "type")?.eq("api_spec")? {
            specs.push(row);
        }
    }
    if specs.is_empty() {
        return Ok(result);
    }
    let dir = staging(py, run_name)?;
    let path = py.import("pathlib")?.getattr("Path")?;
    let copy = py.import("shutil")?.getattr("copy2")?;
    let mut used = HashSet::new();
    for entry in specs {
        let details = entry.get_item("details")?;
        let source = path.call1((details.get_item("target_spec")?.str()?,))?;
        let mut name = text(&source.getattr("name")?)?;
        let mut count = 1;
        while !used.insert(name.clone()) {
            count += 1;
            name = format!(
                "{}-{count}{}",
                source.getattr("stem")?,
                source.getattr("suffix")?
            );
        }
        copy.call1((source, dir.call_method1("joinpath", (&name,))?))?;
        details.set_item("workspace_path", format!("/workspace/{SUBDIR}/{name}"))?;
    }
    result.append(
        kw!(py,"source_path"=>dir.str()?,"workspace_subdir"=>SUBDIR,"protect_metadata"=>false),
    )?;
    Ok(result)
}

pub(super) fn register(module: &Module<'_>) -> PyResult<()> {
    module.add("API_SPEC_WORKSPACE_SUBDIR", SUBDIR)?;
    export!(
        module,
        read_target_list_file,
        stage_api_specs,
        write_fetched_collection
    )
}

#[test]
fn list_reader_preserves_order_and_rejects_invalid_text() -> PyResult<()> {
    Python::attach(|py| {
        let tmp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let file = py
            .import("pathlib")?
            .call_method1("Path", (tmp.getattr("name")?, "sample.txt"))?;
        let path = file.str()?;
        file.call_method1("write_bytes", ("  # note\r\n\n  β \r\n a#b\nβ".as_bytes(),))?;
        assert_eq!(
            read_target_list_file(&path)?.extract::<Vec<String>>()?,
            ["β", "a#b", "β"]
        );
        for (data, message) in [
            (b" # ignored\n".as_slice(), "is empty"),
            (b"\xff".as_slice(), "valid UTF-8"),
        ] {
            file.call_method1("write_bytes", (data,))?;
            let err = read_target_list_file(&path).unwrap_err();
            assert!(err.is_instance_of::<PyValueError>(py));
            assert!(err.value(py).str()?.contains(message)?);
        }
        tmp.call_method0("cleanup")?;
        Ok(())
    })
}
