use super::*;
use pyo3::types::PyBool;

#[pyfunction]
fn init_relay(instance: &Obj<'_>, code: &str) -> PyResult<()> {
    instance.setattr("code", code)?;
    instance
        .py()
        .get_type::<PyException>()
        .call_method1("__init__", (instance, code))?;
    Ok(())
}
#[pyfunction]
fn init_document(instance: &Obj<'_>, status: i32) -> PyResult<()> {
    instance.setattr("status", status)?;
    let msg = if status == 400 {
        "invalid page"
    } else {
        "unknown endpoint"
    };
    instance
        .py()
        .get_type::<PyValueError>()
        .call_method1("__init__", (instance, msg))?;
    Ok(())
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("AUTH_PATH", private_path(py, "viewer-auth.json")?)?;
    let ty = py.import("builtins")?.getattr("type")?;
    for (name, base, init) in [
        (
            "RelayError",
            py.get_type::<PyException>(),
            wrap_pyfunction!(init_relay, m)?,
        ),
        (
            "DocumentError",
            py.get_type::<PyValueError>(),
            wrap_pyfunction!(init_document, m)?,
        ),
    ] {
        let method = py
            .import("functools")?
            .call_method1("partialmethod", (init,))?;
        let attrs = kw!(py,"__module__"=>"strix.interface.viewer.native","__init__"=>method);
        m.add(name, ty.call1((name, (base,), attrs))?)?;
    }
    m.add(
        "InvalidFormError",
        ty.call1((
            "InvalidFormError",
            (m.getattr("RelayError")?,),
            kw!(py,"__module__"=>"strix.interface.viewer.native"),
        ))?,
    )?;
    export!(
        m,
        relay_url,
        _relay,
        viewer_relay,
        deliver_report,
        _auth_request,
        auth_status,
        is_verified,
        forget
    )
}

fn failure(m: &Module<'_>, code: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(m.call_method1("RelayError", (code,))?))
}

fn unavailable(m: &Module<'_>) -> PyResult<PyErr> {
    failure(m, "unavailable")
}

fn checked_reply<'p>(m: &Module<'p>, result: PyResult<Obj<'p>>) -> PyResult<Map<'p>> {
    match result {
        Ok(value) => match value.cast_into::<PyDict>() {
            Ok(reply) => Ok(reply),
            Err(_) => Err(unavailable(m)?),
        },
        Err(e) if transport_error(m.py(), &e)? => {
            let error = unavailable(m)?;
            error.set_cause(m.py(), Some(e));
            Err(error)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn relay_url(py: Python<'_>) -> PyResult<String> {
    py.import("strix.config.loader")?
        .call_method0("load_settings")?
        .getattr("viewer")?
        .getattr("app_url")?
        .call_method1("rstrip", ("/",))?
        .extract()
}

#[pyfunction(pass_module)]
fn _relay<'p>(m: &Module<'p>, args: &Bound<'p, PyList>, payload: &Map<'p>) -> PyResult<Map<'p>> {
    let py = m.py();
    let binary = reporter(m)?;
    let mode: String = py
        .import("os")?
        .call_method1("getenv", ("STRIX_REQUIRE_PQC", "0"))?
        .extract()?;
    let url: String = m.call_method0("relay_url")?.extract()?;
    if !matches!(mode.as_str(), "0" | "1") || !url.starts_with("https://") {
        return Err(failure(
            m,
            if mode == "0" {
                "unavailable"
            } else {
                "strict_tls_unavailable"
            },
        )?);
    }
    let body = payload.copy()?;
    body.set_item("app_url", url)?;
    body.set_item("strict", mode == "1")?;
    let command = PyList::new(py, [text(&binary)?])?;
    command.call_method1("extend", (args,))?;
    // A failed response may follow a successful delivery. Never replay the request.
    let result = checked_reply(
        m,
        (|| {
            let json = py.import("json")?;
            let request = json
                .call_method("dumps", (body,), Some(&kw!(py,"ensure_ascii"=>false)))?
                .call_method0("encode")?;
            let raw = m.call_method1("run_native", (command, request))?;
            json.call_method1("loads", (raw,))
        })(),
    )?;
    let error = get(&result, "error")?;
    if args.get_item(0)?.eq("deliver")? && error.eq("pdf_generation_failed")? {
        return Err(PyValueError::new_err("Native rendering failed"));
    }
    if error.is_truthy()? {
        return Err(failure(m, &text(&error)?)?);
    }
    Ok(result)
}

fn yes(obj: &Obj<'_>) -> bool {
    obj.is(PyBool::new(obj.py(), true))
}

#[pyfunction(pass_module,signature=(**action))]
fn viewer_relay<'p>(m: &Module<'p>, action: Option<&Map<'p>>) -> PyResult<Map<'p>> {
    let py = m.py();
    let action = action.cloned().unwrap_or_else(|| PyDict::new(py));
    let verify = action.as_any().get_item("kind")?.eq("verify")?;
    if verify {
        action.set_item("auth_path", m.getattr("AUTH_PATH")?.str()?)?;
    }
    let reply = match m.call_method1("_relay", (["viewer-relay"], kw!(py,"action"=>action))) {
        Err(e) if e.is_instance_of::<PyFileNotFoundError>(py) => {
            let err = unavailable(m)?;
            err.set_cause(py, Some(e));
            return Err(err);
        }
        other => other?,
    };
    let invalid = get(&reply, "invalid_form")?;
    if matches!(
        invalid.extract::<String>().as_deref(),
        Ok("invalid_email" | "invalid_message" | "invalid_code")
    ) {
        return Err(PyErr::from_value(
            m.call_method1("InvalidFormError", (invalid,))?,
        ));
    }
    if !yes(&get(&reply, "ok")?) {
        return Err(unavailable(m)?);
    }
    if !verify {
        return Ok(kw!(py,"ok"=>true));
    }
    let email = get(&reply, "email")?;
    if !email.is_instance_of::<PyString>() || !email.is_truthy()? {
        return Err(unavailable(m)?);
    }
    Ok(kw!(py,"verified"=>true,"email"=>email))
}

#[pyfunction(pass_module)]
fn deliver_report(m: &Module<'_>, run_dir: &Obj<'_>) -> PyResult<(String, String)> {
    let args = [
        "deliver".into(),
        text(&run_dir.call_method0("absolute")?)?,
        "--submit".into(),
    ];
    let reply = m.call_method1(
        "_relay",
        (
            args,
            kw!(m.py(),"auth_path"=>m.getattr("AUTH_PATH")?.str()?),
        ),
    )?;
    let password = get(&reply, "password")?;
    let filename = get(&reply, "filename")?;
    if !password.is_instance_of::<PyString>()
        || password.len()? != 32
        || !filename.is_instance_of::<PyString>()
    {
        return Err(unavailable(m)?);
    }
    Ok((password.extract()?, filename.extract()?))
}

#[pyfunction(pass_module)]
fn _auth_request<'p>(m: &Module<'p>, operation: &str) -> PyResult<Map<'p>> {
    let py = m.py();
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(unavailable(m)?);
    }
    let json = py.import("json")?;
    let request = json
        .call_method1(
            "dumps",
            (kw!(py,"op"=>operation,"path"=>m.getattr("AUTH_PATH")?.str()?),),
        )?
        .call_method0("encode")?;
    let reply = checked_reply(
        m,
        (|| {
            let raw = m
                .getattr("_auth_pipe")?
                .call_method1("exchange", (binary, request))?;
            json.call_method1("loads", (raw,))
        })(),
    )?;
    if reply.contains("error")? {
        return Err(unavailable(m)?);
    }
    Ok(reply)
}

#[pyfunction(pass_module)]
fn auth_status<'p>(m: &Module<'p>) -> PyResult<Map<'p>> {
    let py = m.py();
    let empty = kw!(py,"verified"=>false,"email"=>py.None());
    let state = match m.call_method1("_auth_request", ("status",)) {
        Err(e) if e.is_instance(py, &m.getattr("RelayError")?) => return Ok(empty),
        other => other?,
    };
    let email = get(&state, "email")?;
    if !email.is_instance_of::<PyString>() || !email.is_truthy()? {
        return Ok(empty);
    }
    Ok(kw!(py,"verified"=>yes(&get(&state,"verified")?),"email"=>email))
}

#[pyfunction(pass_module)]
fn is_verified(m: &Module<'_>) -> PyResult<bool> {
    Ok(yes(&m.call_method0("auth_status")?.get_item("verified")?))
}

#[pyfunction(pass_module)]
fn forget(m: &Module<'_>) -> PyResult<()> {
    let result = m.call_method1("_auth_request", ("forget",))?;
    if !yes(&get(&result, "ok")?) {
        return Err(unavailable(m)?);
    }
    Ok(())
}

#[test]
fn auth_exposes_only_valid_fields() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "native")?;
        register(&m)?;
        let state = kw!(py,"verified"=>1,"email"=>"user@example.invalid","extra"=>"private");
        let mock = py.import("unittest.mock")?.call_method(
            "Mock",
            (),
            Some(&kw!(py,"return_value"=>&state)),
        )?;
        m.setattr("_auth_request", mock)?;
        assert!(!is_verified(&m)?);
        state.set_item("verified", true)?;
        assert!(is_verified(&m)?);
        assert_eq!(auth_status(&m)?.len(), 2);
        state.set_item("email", "")?;
        assert!(!is_verified(&m)?);
        Ok(())
    })
}
