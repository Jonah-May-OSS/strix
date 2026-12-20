//! Consent and receipt lifetime for a user-selected archive. Network I/O
//! goes through the existing HTTP client, including its redirect policy.
#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

#[pyfunction(pass_module,signature=(bundle,*,token))]
fn _upload_scan_source(m: &Module<'_>, bundle: &Obj<'_>, token: Option<&str>) -> PyResult<String> {
    let py = m.py();
    let http = m.getattr("http")?;
    let policy = m.getattr("cloud_policy")?;
    let digest = bundle.getattr("archive_sha256")?.extract::<String>()?;
    let filename = format!(
        "strix-source-{}.zip",
        digest.chars().take(12).collect::<String>()
    );
    let post = |path: &str, body: Map<'_>| {
        let opts = kw!(py,"token"=>token,"body"=>body);
        let response = http.call_method("request", ("POST", path), Some(&opts))?;
        http.call_method1("check", (response,))
    };
    let requested = post(
        "/uploads/request",
        kw!(py,"file_name"=>filename,
        "file_size"=>bundle.getattr("archive_bytes")?,"category"=>"repository"),
    )?;
    let auth = kw!(py,"token"=>token);
    let (id, url, key): (String, String, String) = policy
        .call_method("validate_upload_receipt", (requested,), Some(&auth))?
        .extract()?;
    // Once a receipt exists, every exceptional exit before confirmation
    // (including KeyboardInterrupt) must attempt to discard it.
    let complete = || -> PyResult<()> {
        http.call_method1("upload_file", (url, key, bundle.getattr("archive_path")?))?;
        let receipt = post("/uploads/complete", kw!(py,"upload_id"=>&id))?;
        m.call_method(
            "_validate_completed_upload",
            (receipt,),
            Some(&kw!(py,"expected_id"=>&id)),
        )?;
        Ok(())
    };
    if let Err(error) = complete() {
        policy.call_method("discard_upload", (&id, error.value(py)), Some(&auth))?;
        return Err(error);
    }
    Ok(id)
}

#[pyfunction(pass_module,signature=(record,console,args,body,*,as_json,token))]
fn prepare_and_attach(
    m: &Module<'_>,
    record: &Obj<'_>,
    console: &Obj<'_>,
    args: &Obj<'_>,
    body: &Map<'_>,
    as_json: bool,
    token: Option<&str>,
) -> PyResult<bool> {
    let py = m.py();
    let opts = kw!(py,"as_json"=>as_json);
    let bundle = m.call_method("prepare_scan_source", (console, args), Some(&opts))?;
    record.setattr("bundle", &bundle)?;
    if bundle.is_none() {
        return Ok(false);
    }
    if record
        .call_method("show_dry_run", (console, args), Some(&opts))?
        .is_truthy()?
    {
        return Ok(true);
    }
    let id = m.call_method(
        "_upload_scan_source",
        (bundle,),
        Some(&kw!(py,"token"=>token)),
    )?;
    record.setattr("upload_id", &id)?;
    let existing = get(body, "upload_ids")?;
    let ids = if let Ok(previous) = existing.cast::<PyList>() {
        previous.get_slice(0, previous.len())
    } else {
        PyList::empty(py)
    };
    ids.append(id)?;
    body.set_item("upload_ids", ids)?;
    Ok(false)
}

#[pymodule(gil_used = true)]
fn source_scan(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("http", http(py)?)?;
    m.add(
        "emit",
        py.import("strix.interface.cloud.render")?.getattr("emit")?,
    )?;
    let archive = py.import("strix.interface.cloud.source_upload")?;
    for key in ["prepare_source", "remove_bundle"] {
        m.add(key, archive.getattr(key)?)?;
    }
    let policy = py.import("strix.interface.cloud_policy")?;
    m.add("cloud_policy", &policy)?;
    for key in [
        "prepare_scan_source",
        "_validate_source_digest_approval",
        "_validate_completed_upload",
        "_delete_upload",
    ] {
        m.add(key, policy.getattr(key)?)?;
    }
    m.add_function(wrap_pyfunction!(_upload_scan_source, m)?)?;
    let method = py
        .import("functools")?
        .call_method1("partialmethod", (wrap_pyfunction!(prepare_and_attach, m)?,))?;
    let attrs = kw!(py,"__module__"=>m.name()?,"prepare_and_attach"=>method);
    let record = py.import("builtins")?.call_method1(
        "type",
        ("LocalSourceScan", (policy.getattr("UploadRecord")?,), attrs),
    )?;
    m.add("LocalSourceScan", record)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dry_run_cannot_stage_or_modify_receipts() -> PyResult<()> {
        Python::attach(|py| {
            let mock = py.import("unittest.mock")?;
            let module = PyModule::new(py, "archive")?;
            let stage = mock.call_method0("Mock")?;
            module.add("_upload_scan_source", &stage)?;
            module.add("prepare_scan_source", mock.call_method0("Mock")?)?;
            let record = mock.call_method0("Mock")?;
            let dry = record.getattr("show_dry_run")?;
            let args = PyDict::new(py);
            let existing = PyList::new(py, ["first"])?;
            let body = kw!(py,"upload_ids"=>&existing);
            dry.setattr("return_value", true)?;
            assert!(prepare_and_attach(
                &module, &record, &args, &args, &body, true, None
            )?);
            stage.call_method0("assert_not_called")?;
            assert!(get(&body, "upload_ids")?.is(&existing));
            dry.setattr("return_value", false)?;
            stage.setattr("return_value", "second")?;
            assert!(!prepare_and_attach(
                &module, &record, &args, &args, &body, true, None
            )?);
            assert_eq!(existing.len(), 1);
            assert_eq!(
                get(&body, "upload_ids")?.extract::<Vec<String>>()?,
                ["first", "second"]
            );
            Ok(())
        })
    }
    #[test]
    fn interruption_after_receipt_discards_once_and_preserves_error() -> PyResult<()> {
        Python::attach(|py| {
            let mock = py.import("unittest.mock")?;
            let module = PyModule::new(py, "archive")?;
            let policy = mock.call_method0("Mock")?;
            let client = mock.call_method0("Mock")?;
            module.add("http", &client)?;
            module.add("cloud_policy", &policy)?;
            policy
                .getattr("validate_upload_receipt")?
                .setattr("return_value", ("receipt", "location", "key"))?;
            let interrupt = py.get_type::<PyKeyboardInterrupt>().call0()?;
            client
                .getattr("upload_file")?
                .setattr("side_effect", &interrupt)?;
            let bundle = mock.call_method0("Mock")?;
            bundle.setattr("archive_sha256", "a".repeat(64))?;
            let err = _upload_scan_source(&module, &bundle, None).unwrap_err();
            assert!(err.value(py).is(&interrupt));
            policy.getattr("discard_upload")?.call_method(
                "assert_called_once_with",
                ("receipt", interrupt),
                Some(&kw!(py,"token"=>py.None())),
            )?;
            Ok(())
        })
    }
}
