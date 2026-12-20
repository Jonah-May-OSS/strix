#[macro_use]
#[path = "../../../interface/shared/api.rs"]
mod api;
use api::*;
mod documents;
mod settings;

#[pyfunction(name="local_policy",pass_module,signature=(operation,**fields))]
fn request<'p>(m: &Module<'p>, operation: &str, fields: Option<&Map<'p>>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let binary = m.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PyFileNotFoundError::new_err(
            "Install the matching strix-report or set STRIX_REPORT_BIN",
        ));
    }
    let body = kw!(py,"operation"=>operation);
    if let Some(fields) = fields {
        body.update(fields.as_mapping())?;
    }
    let result = (|| {
        let json = py.import("json")?;
        let payload = if operation == "settings" && body.contains("data")? {
            settings::encode(&body)?
        } else {
            json.call_method("dumps", (body,), Some(&kw!(py,"allow_nan"=>false)))?
                .call_method0("encode")?
        };
        let options = kw!(py,"timeout"=>10);
        // Keep private requests out of the reusable display process.
        let response = match operation {
            "first_run" | "settings" | "profile" | "link" | "environment" | "wallet" => m
                .call_method(
                    "run_native",
                    ([text(&binary)?, "local-policy".into()], payload),
                    Some(&options),
                )?,
            _ => {
                m.getattr("_display")?
                    .call_method("exchange", (binary, payload), Some(&options))?
            }
        };
        json.call_method1("loads", (response,))
    })();
    let value = match result {
        Err(e)
            if e.is_instance_of::<PyValueError>(py)
                || e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?) =>
        {
            let err = PyOSError::new_err(format!("Local {operation} operation failed"));
            err.set_cause(py, Some(e));
            return Err(err);
        }
        other => other?,
    };
    if value.is_instance_of::<PyDict>() && value.contains("local_error")? {
        return Err(PyOSError::new_err(value.get_item("local_error")?.unbind()));
    }
    Ok(value)
}

#[pyfunction(pass_module)]
fn process_environment<'p>(m: &Module<'p>, child: &str) -> PyResult<Map<'p>> {
    let py = m.py();
    let env = py.import("os")?.getattr("environ")?;
    let items = py
        .import("builtins")?
        .call_method1("list", (env.call_method0("items")?,))?;
    let keys = PyList::empty(py);
    for pair in items.try_iter()? {
        // Only sanitized names cross the pipe. Retain the original key locally.
        let key = pair?.get_item(0)?;
        keys.append(
            key.call_method1("encode", ("utf-8", "replace"))?
                .call_method0("decode")?,
        )?;
    }
    let plan = m.call_method(
        "local_policy",
        ("environment",),
        Some(&kw!(py,"child"=>child,"keys"=>keys)),
    )?;
    let pairs =
        py.import("builtins")?
            .call_method("zip", (items, plan), Some(&kw!(py,"strict"=>true)))?;
    let result = PyDict::new(py);
    for pair in pairs.try_iter()? {
        let pair = pair?;
        let dest = pair.get_item(1)?;
        if dest.is_none() {
            continue;
        }
        let item = pair.get_item(0)?;
        let key = if dest.is(pyo3::types::PyBool::new(py, true)) {
            item.get_item(0)?
        } else if child == "restart" && dest.is_instance_of::<PyString>() {
            dest
        } else {
            return Err(PyValueError::new_err("Invalid environment plan"));
        };
        result.set_item(key, item.get_item(1)?)?;
    }
    Ok(result)
}

#[pyfunction(pass_module,signature=(path,action,**fields))]
fn profile<'p>(
    m: &Module<'p>,
    path: &Obj<'p>,
    action: &str,
    fields: Option<&Map<'p>>,
) -> PyResult<Option<Obj<'p>>> {
    if action == "read" && !path.call_method0("exists")?.is_truthy()? {
        return Ok(None);
    }
    let py = m.py();
    let data = kw!(py,"action"=>action);
    if let Some(fields) = fields {
        data.update(fields.as_mapping())?;
    }
    let args = kw!(py,"path"=>path.call_method0("absolute")?.str()?,"data"=>data);
    let result = m.call_method("local_policy", ("profile",), Some(&args))?;
    if result.is_truthy()? {
        Ok(Some(result.get_item("record")?))
    } else {
        Ok(None)
    }
}

#[pymodule(gil_used = true)]
fn local_policy(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let bridge = native(py)?;
    for name in ["executable", "run_native"] {
        m.add(name, bridge.getattr(name)?)?;
    }
    let pipe = bridge.call_method1("_ReportPipe", ("display-policy",))?;
    py.import("atexit")?
        .call_method1("register", (pipe.getattr("close")?,))?;
    m.add("_display", pipe)?;
    documents::register(m)?;
    export!(m, request, profile, process_environment)
}

#[test]
fn private_operations_do_not_reuse_display_process() -> PyResult<()> {
    Python::attach(|py| {
        let module = PyModule::new(py, "policy")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        module.add(
            "executable",
            mock.call((), Some(&kw!(py,"return_value"=>"fixture")))?,
        )?;
        let worker = mock.call0()?;
        worker.setattr("return_value", r#"{"ok":true}"#)?;
        let display = mock.call0()?;
        display
            .getattr("exchange")?
            .setattr("return_value", "null")?;
        module.add("run_native", &worker)?;
        module.add("_display", &display)?;
        for op in [
            "profile",
            "settings",
            "wallet",
            "link",
            "environment",
            "first_run",
        ] {
            assert!(request(&module, op, None)?.get_item("ok")?.is_truthy()?);
        }
        assert_eq!(worker.getattr("call_count")?.extract::<usize>()?, 6);
        display
            .getattr("exchange")?
            .call_method0("assert_not_called")?;
        assert!(request(&module, "display", None)?.is_none());
        display
            .getattr("exchange")?
            .call_method0("assert_called_once")?;
        worker.setattr("return_value", r#"{"local_error":"rejected"}"#)?;
        assert!(request(&module, "profile", None)
            .unwrap_err()
            .is_instance_of::<PyOSError>(py));
        Ok(())
    })
}
