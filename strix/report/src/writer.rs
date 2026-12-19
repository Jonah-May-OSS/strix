use super::*;

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let pipe = py
        .import("strix.interface.viewer.native")?
        .getattr("_ReportPipe")?
        .call1(("run-records",))?;
    py.import("atexit")?
        .call_method1("register", (pipe.getattr("close")?,))?;
    m.add("_records", pipe)?;
    m.add_function(wrap_pyfunction!(reporter_path, m)?)?;
    m.add_function(wrap_pyfunction!(record_exchange, m)?)?;
    m.add_function(wrap_pyfunction!(format_document, m)?)?;
    m.add_function(wrap_pyfunction!(read_run_record, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_run_record, m)?)?;
    m.add_function(wrap_pyfunction!(publish_run, m)?)?;
    m.add_function(wrap_pyfunction!(finding_record, m)?)?;
    m.add_function(wrap_pyfunction!(finish_withdrawal, m)?)?;
    m.add_function(wrap_pyfunction!(findings_fail_build, m)?)?;
    objects::register(m)?;
    m.add_function(wrap_pyfunction!(object_csv_row, m)?)?;
    Ok(())
}
#[pyfunction]
pub fn reporter_path(py: Python<'_>) -> PyResult<String> {
    let path = py
        .import("strix.interface.viewer.native")?
        .call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if path.is_none() {
        return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ));
    }
    path.str()?.extract()
}
#[pyfunction(signature=(request,*,timeout=120))]
fn record_exchange<'p>(
    py: Python<'p>,
    request: &[u8],
    timeout: u32,
) -> PyResult<Bound<'p, PyBytes>> {
    let path = py
        .import("pathlib")?
        .getattr("Path")?
        .call1((reporter_path(py)?,))?;
    let pipe = module(py, "writer")?.getattr("_records")?;
    let response = pipe.call_method(
        "exchange",
        (path, PyBytes::new(py, request)),
        Some(&dict!(py, "timeout" => timeout)),
    )?;
    let frame = response
        .cast::<PyBytes>()?
        .as_bytes()
        .strip_suffix(b"\n")
        .ok_or_else(|| PyOSError::new_err("Incomplete worker response"))?;
    if let Some(data) = frame.strip_prefix(b"ok\t") {
        return Ok(PyBytes::new(py, data));
    }
    if let Some(data) = frame.strip_prefix(b"error\t") {
        return Err(PyOSError::new_err(
            decode(data)?.as_str().unwrap_or("Worker error").to_owned(),
        ));
    }
    Err(PyOSError::new_err("Invalid response status"))
}
fn request(py: Python<'_>, op: &str, values: &[&Obj<'_>]) -> PyResult<Vec<u8>> {
    let mut frame = op.as_bytes().to_vec();
    for (index, item) in values.iter().enumerate() {
        frame.push(b'\t');
        match encode(item) {
            Ok(data) => frame.extend(data),
            Err(e)
                if matches!(op, "publish-accounted" | "publish-run")
                    && index + 1 == values.len()
                    && (e.is_instance_of::<PyTypeError>(py)
                        || e.is_instance_of::<PyValueError>(py)) =>
            {
                frame.extend(b"{}")
            }
            Err(e) => return Err(e),
        }
    }
    Ok(frame)
}
pub fn exchange<'p>(py: Python<'p>, op: &str, values: &[&Obj<'_>]) -> PyResult<Obj<'p>> {
    let timeout = if matches!(op, "read" | "prepare-record" | "csv" | "timing" | "fail-on") {
        30
    } else {
        120
    };
    let frame = request(py, op, values)?;
    let result = module(py, "writer")?.call_method(
        "record_exchange",
        (PyBytes::new(py, &frame),),
        Some(&dict!(py, "timeout" => timeout)),
    )?;
    loads(py, result.cast::<PyBytes>()?.as_bytes())
        .map_err(|e| PyOSError::new_err(format!("Invalid run record worker response: {e}")))
}
#[pyfunction]
pub fn format_document<'p>(operation: &str, data: &Dict<'p>) -> PyResult<Dict<'p>> {
    Ok(exchange(data.py(), operation, &[data])?.cast_into::<PyDict>()?)
}
pub fn path<'p>(run_dir: &Obj<'p>) -> PyResult<Obj<'p>> {
    run_dir
        .py()
        .import("strix.core.paths")?
        .call_method1("run_record_path", (run_dir,))?
        .call_method0("absolute")
}
#[pyfunction]
fn read_run_record<'p>(run_dir: &Obj<'p>) -> PyResult<Dict<'p>> {
    let file = path(run_dir)?;
    let value = exchange(run_dir.py(), "read", &[&file])
        .map_err(|e| PyRuntimeError::new_err(format!("run.json at {file} is unreadable: {e}")))?;
    value
        .cast_into::<PyDict>()
        .map_err(|_| PyTypeError::new_err(format!("run.json at {file} is not an object")))
}
#[pyfunction]
fn prepare_run_record(
    run_dir: &Obj<'_>,
    name: &str,
    auth_mode: &str,
    fields: &Dict<'_>,
) -> PyResult<()> {
    let py = run_dir.py();
    let header = dict!(py, "run_name" => name, "auth_mode" => auth_mode);
    exchange(py, "prepare-record", &[&path(run_dir)?, &header, fields])?;
    Ok(())
}
#[pyfunction(signature=(run_dir,record,reports,*,coverage=None,tool_version=None,ledger=None))]
fn publish_run<'p>(
    run_dir: &Obj<'p>,
    record: &Dict<'p>,
    reports: &Obj<'p>,
    coverage: Option<&Obj<'p>>,
    tool_version: Option<&Obj<'p>>,
    ledger: Option<&Obj<'p>>,
) -> PyResult<Obj<'p>> {
    let py = run_dir.py();
    let file = path(run_dir)?;
    let none = py.None().into_bound(py);
    let version = tool_version.unwrap_or(&none);
    let data = coverage.unwrap_or(&none);
    let receipt = if let Some(ledger) = ledger {
        let metadata = record.copy()?;
        metadata.call_method1("pop", ("llm_usage", py.None()))?;
        let bytes = request(
            py,
            "publish-accounted",
            &[&file, &metadata, version, reports, data],
        )?;
        let reply = ledger.call_method1("publish", (PyBytes::new(py, &bytes),))?;
        record.set_item("llm_usage", reply.get_item(0)?)?;
        reply.get_item(1)?
    } else {
        exchange(py, "publish-run", &[&file, record, version, reports, data])?
    };
    receipt.get_item("warnings")
}
#[pyfunction]
fn findings_fail_build(reports: &Obj<'_>, fail_on: Option<&str>) -> PyResult<bool> {
    let py = reports.py();
    let levels = PyList::empty(py);
    for row in reports.try_iter()? {
        levels.append(field(&row?, "severity")?)?;
    }
    exchange(
        py,
        "fail-on",
        &[&(fail_on, levels).into_pyobject(py)?.into_any()],
    )?
    .extract()
}
#[pyfunction]
pub(super) fn object_csv_row(fields: &Obj<'_>) -> PyResult<String> {
    exchange(fields.py(), "csv", &[fields])?.extract()
}

#[pyfunction]
pub fn finding_record<'p>(operation: &str, payload: &Dict<'p>) -> PyResult<Obj<'p>> {
    let py = payload.py();
    let op = format!("finding-{operation}");
    if let Some(history) = payload.get_item("history")? {
        if let Ok(history) = history.cast::<PyList>() {
            let ids = PyList::empty(py);
            for row in history {
                if row.is_instance_of::<PyDict>() {
                    ids.append(dict!(py, "id" => field(&row, "id")?))?;
                } else {
                    ids.append(py.None())?;
                }
            }
            let sanitized = payload.copy()?;
            sanitized.set_item("history", ids)?;
            return exchange(py, &op, &[&sanitized]);
        }
    }
    exchange(py, &op, &[payload])
}

#[pyfunction]
pub fn finish_withdrawal(run_dir: &Obj<'_>, report_id: &str, deleted_at: &str) -> PyResult<()> {
    let py = run_dir.py();
    let file = path(run_dir)?;
    let proof = dict!(py, "id" => report_id, "deleted_at" => deleted_at);
    exchange(py, "finish-withdrawal", &[&file, &proof])?;
    Ok(())
}
