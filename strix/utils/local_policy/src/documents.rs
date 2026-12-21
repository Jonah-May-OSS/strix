//! Local document validation. Preserve Python's arbitrary precision numbers,
//! safe YAML loader and exception causes. No URL resolution or remote reads.
use super::api::*;
use pyo3::types::PyFrozenSet;
pyo3::create_exception!(
    strix.utils.api_spec,
    SpecParseError,
    PyValueError,
    "Raised when a spec cannot be read, recognized, or fetched."
);

fn invalid(py: Python<'_>, message: String, cause: PyErr) -> PyErr {
    let error = SpecParseError::new_err(message);
    error.set_cause(py, Some(cause));
    error
}

#[pyfunction]
fn load_spec<'p>(path: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = path.py();
    let file = py.import("pathlib")?.call_method1("Path", (path,))?;
    let source = match file.call_method("read_text", (), Some(&kw!(py,"encoding"=>"utf-8"))) {
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            return Err(invalid(
                py,
                format!("Cannot read spec {file}: {}", e.value(py)),
                e,
            ))
        }
        result => result?,
    };
    let json = py.import("json")?;
    let data = match json.call_method1("loads", (&source,)) {
        Err(e) if e.is_instance(py, &json.getattr("JSONDecodeError")?) => {
            let yaml = py.import("yaml")?;
            match yaml.call_method1("safe_load", (source,)) {
                Err(e) if e.is_instance(py, &yaml.getattr("YAMLError")?) => {
                    return Err(invalid(
                        py,
                        format!("{file} is not valid JSON or YAML: {}", e.value(py)),
                        e,
                    ))
                }
                result => result?,
            }
        }
        result => result?,
    };
    if !data.is_instance_of::<PyDict>() {
        return Err(SpecParseError::new_err(format!(
            "{file} does not contain a mapping at the top level"
        )));
    }
    Ok(data)
}

#[pyfunction]
fn classify_spec(raw: &Obj<'_>) -> PyResult<Option<&'static str>> {
    if get(raw, "openapi")?.is_instance_of::<PyString>() {
        return Ok(Some("openapi"));
    }
    if get(raw, "swagger")?
        .str()?
        .call_method1("startswith", ("2",))?
        .is_truthy()?
    {
        return Ok(Some("swagger"));
    }
    let info = get(raw, "info")?;
    if info.is_instance_of::<PyDict>() && (info.contains("_postman_id")? || raw.contains("item")?) {
        return Ok(Some("postman"));
    }
    Ok(None)
}

#[pyfunction]
fn detect_spec_format<'p>(path: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = path.py();
    let api = py.import("strix.utils.api_spec")?;
    let suffix = path.getattr("suffix")?.call_method0("lower")?;
    if api.getattr("SPEC_EXTENSIONS")?.contains(suffix)? {
        match api.call_method1("load_spec", (path,)) {
            Ok(raw) => return api.call_method1("classify_spec", (raw,)),
            Err(e) if e.is_instance_of::<SpecParseError>(py) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(py.None().into_bound(py))
}

#[pyfunction]
fn spec_title<'p>(raw: &Obj<'p>) -> PyResult<Obj<'p>> {
    let info = get(raw, "info")?;
    if info.is_instance_of::<PyDict>() {
        for field in ["title", "name"] {
            let value = get(&info, field)?;
            if value.is_truthy()? {
                let label = value.str()?.call_method0("strip")?;
                if label.is_truthy()? {
                    return Ok(label);
                }
                break;
            }
        }
    }
    Ok(PyString::new(raw.py(), "API").into_any())
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add(
        "SPEC_EXTENSIONS",
        PyFrozenSet::new(m.py(), [".json", ".yaml", ".yml"])?,
    )?;
    m.add("SpecParseError", m.py().get_type::<SpecParseError>())?;
    export!(m, load_spec, classify_spec, detect_spec_format, spec_title)
}

#[test]
fn format_precedence_and_empty_labels() -> PyResult<()> {
    Python::attach(|py| {
        let info = kw!(py,"title"=>"  ","name"=>"secondary");
        let record = kw!(py,"info"=>info,"item"=>PyList::empty(py),"swagger"=>2.0,"openapi"=>"3.0");
        assert_eq!(classify_spec(&record)?, Some("openapi"));
        assert!(spec_title(&record)?.eq("API")?);
        record.del_item("openapi")?;
        assert_eq!(classify_spec(&record)?, Some("swagger"));
        record.del_item("swagger")?;
        assert_eq!(classify_spec(&record)?, Some("postman"));
        Ok(())
    })
}
