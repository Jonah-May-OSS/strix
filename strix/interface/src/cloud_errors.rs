//! Cloud error presentation. Preserve the service's exit status and metadata,
//! including cleanup uncertainty, without mutating the original response.
use crate::api::*;

fn cloud_exception<'p>(payload: &Map<'p>, message: String, code: i32) -> PyResult<Obj<'p>> {
    let py = payload.py();
    payload.set_item("error", &message)?;
    let opts = kw!(py,"exit_code"=>code,"payload"=>payload);
    http(py)?.call_method("CloudError", (message,), Some(&opts))
}

fn inherit(payload: &Map<'_>, error: &Obj<'_>, keep_detail: bool) -> PyResult<i32> {
    let h = http(payload.py())?;
    if !error.is_instance(&h.getattr("CloudError")?)? {
        return h.getattr("EXIT_ERROR")?.extract();
    }
    let original = error.getattr("payload")?;
    if original.is_instance_of::<PyDict>() {
        payload.call_method1("update", (original,))?;
    } else if keep_detail && !original.is_none() {
        payload.set_item("detail", original)?;
    }
    error.getattr("exit_code")?.extract()
}

#[pyfunction]
pub(super) fn _created_id<'p>(created: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    if let Ok(fields) = created.cast::<PyDict>() {
        for (name, value) in fields.iter() {
            if (name.eq("id")? || name.call_method1("endswith", ("_id",))?.is_truthy()?)
                && value.is_instance_of::<PyString>()
                && value.call_method0("strip")?.is_truthy()?
            {
                return Ok(Some(value));
            }
        }
    }
    Ok(None)
}

#[pyfunction(signature=(result,*,error=None,interrupted=false))]
pub(super) fn _wait_status_error<'p>(
    result: &Obj<'p>,
    error: Option<&Obj<'p>>,
    interrupted: bool,
) -> PyResult<Obj<'p>> {
    let py = result.py();
    let payload = kw!(py,"status_unknown"=>true);
    let (prefix, code) = if interrupted {
        payload.set_item("interrupted", true)?;
        ("Interrupted while waiting".to_owned(), 130)
    } else if let Some(e) = error {
        (
            format!("Waiting for the remote operation failed: {e}"),
            e.getattr("exit_code")?.extract()?,
        )
    } else {
        (
            "Waiting for the remote operation failed: None".to_owned(),
            http(py)?.getattr("EXIT_ERROR")?.extract()?,
        )
    };
    let mut message = format!("{prefix}; the remote operation may still be running.");
    if let Some(id) = _created_id(result)? {
        payload.set_item("operation_id", &id)?;
        message.push_str(&format!(" Operation ID: {id}."));
    }
    message.push_str(" Check its status before retrying.");
    cloud_exception(&payload, message, code)
}

#[pyfunction]
fn _source_cleanup_note(upload_id: &str, cleanup_error: &Obj<'_>) -> String {
    format!(
        "Cleanup of source upload {upload_id} could not be confirmed: \
                {cleanup_error}. Retry with `strix cloud uploads delete {upload_id}`."
    )
}

#[pyfunction]
pub(super) fn _source_cleanup_error<'p>(
    upload_id: &str,
    error: &Obj<'p>,
    cleanup_error: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let payload = PyDict::new(error.py());
    let code = inherit(&payload, error, true)?;
    payload.set_item("upload_id", upload_id)?;
    payload.set_item("upload_retained", true)?;
    payload.set_item("cleanup_unknown", true)?;
    let note = _source_cleanup_note(upload_id, cleanup_error);
    cloud_exception(&payload, format!("{error} {note}"), code)
}

fn uncertain<'p>(
    py: Python<'p>,
    upload: Option<&str>,
    error: Option<&Obj<'p>>,
    key: Option<&str>,
) -> PyResult<Obj<'p>> {
    let payload = kw!(py,"launch_outcome_unknown"=>true);
    let code = if let Some(err) = error {
        inherit(&payload, err, upload.is_some())?
    } else {
        payload.set_item("interrupted", true)?;
        130
    };
    if let Some(id) = upload {
        payload.set_item("upload_id", id)?;
        payload.set_item("upload_retained", true)?;
        payload.set_item("launch_outcome_unknown", true)?;
    }
    let mut message = match (upload, error) {
        (None, None) => {
            "Interrupted while starting the scan. The launch outcome is unknown; check \
                `strix cloud scans list` before retrying."
                .to_owned()
        }
        (None, Some(e)) => format!(
            "{e} The scan launch outcome is unknown; check `strix cloud scans list` \
                before retrying to avoid a duplicate scan or charge."
        ),
        (Some(id), None) => format!(
            "Interrupted while starting the scan. The launch outcome is unknown, so \
                source upload {id} was retained. Check `strix cloud scans list` before \
                retrying; if no scan was created, run `strix cloud uploads delete {id}`."
        ),
        (Some(id), Some(e)) => format!(
            "{e} The scan launch outcome is unknown, so source upload {id} was retained. \
                Check `strix cloud scans list` before retrying; if no scan was created, \
                clean it up with `strix cloud uploads delete {id}`. Linked uploads cannot be \
                deleted."
        ),
    };
    if let Some(key) = key.filter(|s| !s.is_empty()) {
        payload.set_item("idempotency_key", key)?;
        payload.set_item("retry_safe", true)?;
        payload.set_item("retry_same_request", true)?;
        let qualifier = if upload.is_some() {
            "only with the same request body and"
        } else {
            "with the same request and"
        };
        message.push_str(&format!(
            " An exact retry is safe {qualifier} `--idempotency-key {key}`."
        ));
    }
    cloud_exception(&payload, message, code)
}

#[pyfunction(signature=(idempotency_key=None))]
pub(super) fn _interrupted_scan_launch_error<'p>(
    py: Python<'p>,
    idempotency_key: Option<&str>,
) -> PyResult<Obj<'p>> {
    uncertain(py, None, None, idempotency_key)
}

#[pyfunction(signature=(error,idempotency_key=None))]
pub(super) fn _ambiguous_scan_launch_error<'p>(
    error: &Obj<'p>,
    idempotency_key: Option<&str>,
) -> PyResult<Obj<'p>> {
    uncertain(error.py(), None, Some(error), idempotency_key)
}

#[pyfunction(signature=(upload_id,idempotency_key=None))]
pub(super) fn _interrupted_source_upload_error<'p>(
    py: Python<'p>,
    upload_id: &str,
    idempotency_key: Option<&str>,
) -> PyResult<Obj<'p>> {
    uncertain(py, Some(upload_id), None, idempotency_key)
}

#[pyfunction(signature=(upload_id,error,idempotency_key=None))]
pub(super) fn _retained_source_upload_error<'p>(
    upload_id: &str,
    error: &Obj<'p>,
    idempotency_key: Option<&str>,
) -> PyResult<Obj<'p>> {
    uncertain(error.py(), Some(upload_id), Some(error), idempotency_key)
}

#[pyfunction(signature=(console,cmd,args,result,*,as_json))]
pub(super) fn render_result(
    console: &Obj<'_>,
    cmd: &Obj<'_>,
    args: &Obj<'_>,
    result: &Obj<'_>,
    as_json: bool,
) -> PyResult<i32> {
    let py = console.py();
    let runner = py.import("strix.interface.cloud.runner")?;
    let view = format!("{} {}", cmd.getattr("method")?, cmd.getattr("path")?);
    let (skip, hint) = match view.as_str() {
        "GET /workspaces" => (
            vec!["id"],
            Some("Switch with `strix cloud workspaces use NUMBER`."),
        ),
        "GET /integrations" => (
            vec![],
            Some(
                "For Git providers, disconnect with `strix cloud integrations disconnect \
                PROVIDER --installation-id INSTALLATION_ID`; omit the ID for Slack.",
            ),
        ),
        _ => (vec![], None),
    };
    let opts = kw!(py,"as_json"=>as_json,"row_numbers"=>hint.is_some(),"hint"=>hint,"view"=>view);
    opts.set_item(
        "omit_columns",
        py.import("builtins")?.call_method1("frozenset", (skip,))?,
    )?;
    opts.set_item(
        "warning",
        runner.call_method1("_one_time_secret_warning", (cmd, args, result))?,
    )?;
    runner.call_method("emit", (console, result), Some(&opts))?;
    http(py)?.getattr("EXIT_OK")?.extract()
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        _created_id,
        _wait_status_error,
        _source_cleanup_note,
        _source_cleanup_error,
        _interrupted_scan_launch_error,
        _ambiguous_scan_launch_error,
        _interrupted_source_upload_error,
        _retained_source_upload_error,
        render_result
    )
}

#[test]
fn unknown_outcomes_preserve_service_details_and_exit_status() -> PyResult<()> {
    Python::attach(|py| {
        let original = kw!(py,"detail"=>"offline");
        let args = kw!(py,"payload"=>&original,"exit_code"=>4);
        let cause = http(py)?.call_method("CloudError", ("lost",), Some(&args))?;
        let error = uncertain(py, Some("staged"), Some(&cause), Some("key"))?;
        assert!(error.getattr("exit_code")?.eq(4)?);
        let fields = error.getattr("payload")?;
        assert!(fields.get_item("detail")?.eq("offline")?);
        assert!(fields.get_item("upload_retained")?.is_truthy()?);
        assert!(fields.get_item("idempotency_key")?.eq("key")?);
        assert_eq!(original.len(), 1);
        Ok(())
    })
}
