//! Read-only status display for pending cloud operations. The server may still
//! be working after the local deadline, so a timeout never implies failure.
use crate::api::*;

fn terminal_status(status: &str) -> bool {
    matches!(
        status.to_ascii_lowercase().as_str(),
        "completed"
            | "failed"
            | "cancelled"
            | "canceled"
            | "stopped"
            | "error"
            | "expired"
            | "succeeded"
    )
}

#[pyfunction]
fn _validated_operation_result<'p>(result: &Obj<'p>, cmd: &Obj<'p>) -> PyResult<Obj<'p>> {
    if cmd.getattr("wait_path")?.is_truthy()? && super::cloud_errors::_created_id(result)?.is_none()
    {
        return Err(cloud_error(
            result.py(),
            "the platform returned a successful operation response without an operation ID.",
        )?);
    }
    Ok(result.clone())
}

#[pyfunction(signature=(console,cmd,created,*,token,as_json,wait_timeout))]
fn _wait<'p>(
    console: &Obj<'p>,
    cmd: &Obj<'p>,
    created: &Obj<'p>,
    token: &Obj<'p>,
    as_json: bool,
    wait_timeout: f64,
) -> PyResult<Obj<'p>> {
    let py = console.py();
    let template = cmd.getattr("wait_path")?;
    if !template.is_truthy()? {
        return Ok(created.clone());
    }
    let Some(id) = super::cloud_errors::_created_id(created)? else {
        return Err(cloud_error(
            py,
            "cannot wait because the platform response did not include an operation ID.",
        )?);
    };
    let path = template.call_method1("replace", ("{id}", &id))?;
    if !as_json {
        say(
            console,
            &format!(
                "[dim]Waiting for {} to reach a final state…[/]",
                markup(&id)?
            ),
        )?;
    }
    _poll(console, &path, token, as_json, wait_timeout)
}

#[pyfunction(signature=(console,path,*,token,as_json,wait_timeout))]
fn _poll<'p>(
    console: &Obj<'p>,
    path: &Obj<'p>,
    token: &Obj<'p>,
    as_json: bool,
    wait_timeout: f64,
) -> PyResult<Obj<'p>> {
    let py = console.py();
    let time = py.import("time")?;
    let http = http(py)?;
    let runner = py.import("strix.interface.cloud.runner")?;
    let clock = || time.call_method0("monotonic")?.extract::<f64>();
    let deadline = clock()? + wait_timeout;
    let opts = kw!(py,"token"=>token);
    loop {
        let reply = http.call_method("request", ("GET", path), Some(&opts))?;
        let current = http.call_method1("check", (reply,))?;
        let status = if current.is_instance_of::<PyDict>() {
            text(&current.call_method1("get", ("status", ""))?)?
        } else {
            String::new()
        };
        if terminal_status(&status) {
            return Ok(current);
        }
        if !as_json {
            let label = if status.is_empty() {
                "unknown"
            } else {
                &status
            };
            say(console, &format!("[dim]  status: {}[/]", mark(py, label)?))?;
        }
        let remaining = deadline - clock()?;
        if remaining <= 0.0 {
            let duration = py
                .import("builtins")?
                .call_method1("format", (wait_timeout, "g"))?;
            return Err(cloud_error(
                py,
                &format!(
                    "wait timed out after {duration} seconds; the remote operation is still \
                running. Re-run its get command to check the status."
                ),
            )?);
        }
        let interval = runner.getattr("_WAIT_POLL_S")?.extract::<f64>()?;
        time.call_method1("sleep", (interval.min(remaining),))?;
    }
}

/// On a local failure preserve the original receipt, including its operation
/// ID. A stopped wait says nothing about the remote outcome.
#[pyfunction(signature=(console,cmd,args,path,result,*,token,as_json))]
fn wait_for_result<'p>(
    console: &Obj<'p>,
    cmd: &Obj<'p>,
    args: &Obj<'p>,
    path: &Obj<'p>,
    result: &Obj<'p>,
    token: &Obj<'p>,
    as_json: bool,
) -> PyResult<Obj<'p>> {
    if !attr(args, "wait")?.is_truthy()? {
        return Ok(result.clone());
    }
    let py = console.py();
    let runner = py.import("strix.interface.cloud.runner")?;
    let timeout = py
        .import("builtins")?
        .call_method1(
            "getattr",
            (
                args,
                "wait_timeout",
                runner.getattr("_DEFAULT_WAIT_TIMEOUT_S")?,
            ),
        )?
        .extract::<f64>()?;
    let response = if cmd.getattr("wait_self")?.is_truthy()? {
        _poll(console, path, token, as_json, timeout)
    } else {
        _wait(console, cmd, result, token, as_json, timeout)
    };
    match response {
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => Err(PyErr::from_value(
            super::cloud_errors::_wait_status_error(result, None, true)?,
        )),
        Err(e) if e.is_instance(py, &http(py)?.getattr("CloudError")?) => {
            let error = PyErr::from_value(super::cloud_errors::_wait_status_error(
                result,
                Some(e.value(py)),
                false,
            )?);
            error.set_cause(py, Some(e));
            Err(error)
        }
        other => other,
    }
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        wait_for_result,
        _validated_operation_result,
        _wait,
        _poll
    )
}

#[test]
fn final_status_recognizes_both_spellings() {
    for status in [
        "cancelled",
        "CANCELED",
        "Failed",
        "completed",
        "succeeded",
        "stopped",
        "expired",
        "error",
    ] {
        assert!(terminal_status(status));
    }
    for status in ["", "queued", "running", "pending"] {
        assert!(!terminal_status(status));
    }
}
