#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

fn request<'p>(
    m: &Module<'p>,
    run: &Obj<'p>,
    op: &str,
    fields: Map<'p>,
) -> PyResult<Bound<'p, PyBytes>> {
    let py = m.py();
    let binary = native(py)?.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ));
    }
    let data = kw!(py,"op"=>op,"root"=>m.getattr("HISTORY_DIR")?.str()?,"run"=>run.call_method0("resolve")?.str()?);
    data.update(fields.as_mapping())?;
    let payload = py
        .import("json")?
        .call_method("dumps", (data,), Some(&kw!(py,"ensure_ascii"=>false)))?
        .call_method0("encode")?;
    let response = match m
        .getattr("_history")?
        .call_method1("exchange", (binary, payload))
    {
        Err(e) if e.is_instance_of::<PyValueError>(py) => {
            return Err(PyOSError::new_err("Invalid private history response"))
        }
        other => other?,
    };
    let bytes = response.cast::<PyBytes>()?.as_bytes();
    if bytes == b"error\n" {
        return Err(PyOSError::new_err("Private history unavailable"));
    }
    Ok(PyBytes::new(py, bytes.strip_suffix(b"\n").unwrap_or(bytes)))
}

#[pyfunction(pass_module,signature=(run_dir,agent_id,content,summary=None))]
fn record_approval_history(
    m: &Module<'_>,
    run_dir: &Obj<'_>,
    agent_id: &str,
    content: &str,
    summary: Option<&str>,
) -> PyResult<()> {
    let fields = kw!(m.py(),"agent_id"=>agent_id,"content"=>content,"summary"=>summary);
    if request(m, run_dir, "append", fields)?.as_bytes() != b"ok" {
        return Err(PyOSError::new_err("Private history write failed"));
    }
    Ok(())
}
#[pyfunction(pass_module,signature=(run_dir,previous))]
fn transcript_frame<'p>(
    m: &Module<'p>,
    run_dir: &Obj<'p>,
    previous: Option<&str>,
) -> PyResult<Bound<'p, PyBytes>> {
    let py = m.py();
    let mut external = py.None().into_bound(py);
    if env(py, "STRIX_TRANSCRIPT_BIN")?.is_truthy()? {
        let host = native(py)?;
        let reader =
            host.call_method1("executable", ("strix-transcript", "STRIX_TRANSCRIPT_BIN"))?;
        if reader.is_none() {
            return Err(PyFileNotFoundError::new_err("Missing transcript reader"));
        }
        let args = PyList::new(
            py,
            [reader.str()?, run_dir.call_method0("absolute")?.str()?],
        )?;
        external = match m.call_method1("run_native", (args,)) {
            Err(e) if e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?) => {
                return Err(PyOSError::new_err("Transcript override failed"))
            }
            result => result?.call_method1("decode", ("utf-8",))?,
        };
    }
    request(
        m,
        run_dir,
        "snapshot",
        kw!(py,"previous"=>previous,"external"=>external),
    )
}
#[pyfunction(pass_module)]
fn history_json<'p>(m: &Module<'p>, run_dir: &Obj<'p>) -> PyResult<Bound<'p, PyBytes>> {
    let response = request(m, run_dir, "read", PyDict::new(m.py()))?;
    let bytes = response.as_bytes();
    if !bytes.starts_with(b"[") || !bytes.ends_with(b"]") {
        return Err(PyOSError::new_err("Invalid history data"));
    }
    Ok(response)
}
#[pymodule(gil_used = true)]
fn approval_history(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("HISTORY_DIR", private_path(py, "approval-history")?)?;
    let pipe = native(py)?.call_method1("_ReportPipe", ("private-history",))?;
    py.import("atexit")?
        .call_method1("register", (pipe.getattr("close")?,))?;
    m.add("run_native", native(py)?.getattr("run_native")?)?;
    m.add("_history", pipe)?;
    export!(m, history_json, record_approval_history, transcript_frame)
}

#[cfg(test)]
mod tests;
