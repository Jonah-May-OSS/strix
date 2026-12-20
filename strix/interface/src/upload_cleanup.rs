//! A staged archive can only be discarded before submission or after a
//! definitive rejection. Preserve the receipt on an ambiguous outcome.
use crate::api::*;
use crate::cloud_errors::{
    _interrupted_source_upload_error, _retained_source_upload_error, _source_cleanup_error,
};
use pyo3::types::PyTuple;

fn owner(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.cloud.source_scan")
}

#[pyfunction(signature=(completed,*,expected_id))]
fn _validate_completed_upload(completed: &Obj<'_>, expected_id: &str) -> PyResult<()> {
    if completed.is_instance_of::<PyDict>() && get(completed, "id")?.eq(expected_id)? {
        return Ok(());
    }
    let message = "the platform returned an invalid source upload completion response.";
    Err(PyErr::from_value(
        owner(completed.py())?
            .getattr("http")?
            .call_method1("CloudError", (message,))?,
    ))
}

#[pyfunction(signature=(upload_id,*,token))]
fn _delete_upload(py: Python<'_>, upload_id: &str, token: Option<&str>) -> PyResult<()> {
    let http = owner(py)?.getattr("http")?;
    let quoted = py
        .import("urllib.parse")?
        .call_method1("quote", (upload_id, ""))?;
    let args = kw!(py,"token"=>token);
    let response = http.call_method(
        "request",
        ("DELETE", format!("/uploads/{quoted}")),
        Some(&args),
    )?;
    let status = response.getattr("status_code")?.extract::<i32>()?;
    if status != 404 && !(200..300).contains(&status) {
        http.call_method1("check", (response,))?;
    }
    Ok(())
}

fn chained(value: Obj<'_>, error: &Obj<'_>) -> PyErr {
    let exception = PyErr::from_value(value);
    exception.set_cause(
        error.py(),
        error
            .is_instance_of::<PyException>()
            .then(|| PyErr::from_value(error.clone())),
    );
    exception
}

#[pyfunction(signature=(upload_id,error,*,token))]
fn discard_upload(upload_id: &str, error: &Obj<'_>, token: Option<&str>) -> PyResult<()> {
    let py = error.py();
    let module = owner(py)?;
    let kwargs = kw!(py,"token"=>token);
    let Err(cleanup) = module.call_method("_delete_upload", (upload_id,), Some(&kwargs)) else {
        return Ok(());
    };
    let cloud = module.getattr("http")?.getattr("CloudError")?;
    if !cleanup.is_instance_of::<PyKeyboardInterrupt>(py)
        && !cleanup.value(py).is_instance(&cloud)?
    {
        return Err(cleanup);
    }
    let cause = if error.is_instance_of::<PyException>() {
        error.clone()
    } else {
        cloud.call(
            ("source upload interrupted.",),
            Some(&kw!(py,"exit_code"=>130)),
        )?
    };
    Err(chained(
        _source_cleanup_error(upload_id, &cause, cleanup.value(py))?,
        error,
    ))
}

#[pyclass(subclass, module = "strix.interface.cloud_policy")]
struct UploadCleanup;

fn failure(
    slf: &Obj<'_>,
    error: &Obj<'_>,
    definitive: bool,
    request: bool,
    token: Option<&str>,
) -> PyResult<()> {
    let Some(id) = slf.getattr("upload_id")?.extract::<Option<String>>()? else {
        return Ok(());
    };
    if definitive {
        return discard_upload(&id, error, token);
    }
    let key = slf
        .getattr("idempotency_key")?
        .extract::<Option<String>>()?;
    if request && error.is_instance_of::<PyKeyboardInterrupt>() {
        return Err(chained(
            _interrupted_source_upload_error(slf.py(), &id, key.as_deref())?,
            error,
        ));
    }
    if error.is_instance_of::<PyException>() {
        return Err(chained(
            _retained_source_upload_error(&id, error, key.as_deref())?,
            error,
        ));
    }
    Ok(())
}

#[pymethods]
impl UploadCleanup {
    #[new]
    #[pyo3(signature=(*_args,**_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Map<'_>>) -> Self {
        Self
    }

    fn mark_launch_started(slf: &Bound<'_, Self>) -> PyResult<()> {
        slf.setattr("_launch_started", !slf.getattr("upload_id")?.is_none())
    }

    #[pyo3(signature=(error,*,token))]
    fn handle_request_failure(
        slf: &Bound<'_, Self>,
        error: &Obj<'_>,
        token: Option<&str>,
    ) -> PyResult<()> {
        failure(
            slf,
            error,
            !slf.getattr("_launch_started")?.is_truthy()?,
            true,
            token,
        )
    }

    #[pyo3(signature=(error,*,definitive,token))]
    fn handle_response_failure(
        slf: &Bound<'_, Self>,
        error: &Obj<'_>,
        definitive: bool,
        token: Option<&str>,
    ) -> PyResult<()> {
        failure(slf, error, definitive, false, token)
    }

    fn wrap_result<'p>(
        slf: &Bound<'p, Self>,
        result: &Obj<'p>,
        args: &Obj<'p>,
    ) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let bundle = slf.getattr("bundle")?;
        if bundle.is_none() {
            return Ok(result.clone());
        }
        let kwargs = kw!(py,"show_files"=>attr(args,"show_files")?.is_truthy()?);
        let manifest = bundle.call_method("summary", (), Some(&kwargs))?;
        Ok(
            kw!(py,"source"=>manifest,"upload_id"=>slf.getattr("upload_id")?,"scan"=>result)
                .into_any(),
        )
    }

    fn close(slf: &Bound<'_, Self>) -> PyResult<()> {
        let bundle = slf.getattr("bundle")?;
        if !bundle.is_none() {
            owner(slf.py())?.call_method1("remove_bundle", (bundle,))?;
        }
        Ok(())
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<UploadCleanup>()?;
    export!(
        m,
        discard_upload,
        _delete_upload,
        _validate_completed_upload
    )
}
