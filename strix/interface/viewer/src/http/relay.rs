//! Form and report responses for session-authorized browser requests.
//! Send only configured fields to the relay and expose only public error codes.
use super::*;
use pyo3::{exceptions::PyFileNotFoundError, types::PyString};

fn policy<'p>(handler: &Obj<'p>) -> PyResult<Obj<'p>> {
    handler.getattr("_viewer_state")?.getattr("policy")
}

fn relay_error(handler: &Obj<'_>, err: PyErr) -> PyResult<()> {
    let py = handler.py();
    if !err
        .value(py)
        .is_instance(&native(py)?.getattr("RelayError")?)?
    {
        return Err(err);
    }
    let errors = policy(handler)?.get_item("relay")?.get_item("errors")?;
    let code = err.value(py).getattr("code")?;
    let code = if errors.contains(&code)? {
        code.extract::<String>()?
    } else {
        "unavailable".to_owned()
    };
    error(handler, errors.get_item(&code)?.extract()?, &code)
}

pub(super) fn form(handler: &Obj<'_>, form: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let body = handler.call_method0("_read_body")?;
    let fields = PyDict::new(py);
    let kind = form.get_item("kind")?;
    for name in form.get_item("names")?.try_iter()? {
        let name = name?;
        let value = body.call_method1("get", (&name,))?;
        if value.is_instance_of::<PyString>() {
            fields.set_item(name, value)?;
        }
    }
    fields.set_item("kind", &kind)?;
    let module = native(py)?;
    match module.call_method("viewer_relay", (), Some(&fields)) {
        Ok(result) => {
            if kind.eq("feedback")? {
                py.import("strix.telemetry")?
                    .getattr("posthog")?
                    .call_method0("viewer_feedback_submitted")?;
            }
            send_json(handler, 200, &result, None)
        }
        Err(e)
            if e.value(py)
                .is_instance(&module.getattr("InvalidFormError")?)? =>
        {
            error(
                handler,
                400,
                &e.value(py).getattr("code")?.extract::<String>()?,
            )
        }
        Err(e) => relay_error(handler, e),
    }
}

pub(super) fn forget(handler: &Obj<'_>) -> PyResult<()> {
    if let Err(e) = native(handler.py())?.call_method0("forget") {
        return relay_error(handler, e);
    }
    let result = PyDict::new(handler.py());
    result.set_item("ok", true)?;
    send_json(handler, 200, &result, None)
}

pub(super) fn report(handler: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let module = native(py)?;
    if !module.call_method0("is_verified")?.is_truthy()? {
        return error(handler, 401, "unverified");
    }
    let state = handler.getattr("_viewer_state")?;
    let run = handler
        .call_method0("_read_body")?
        .call_method1("get", ("run",))?;
    let name = if run.is_truthy()? {
        let s = run.str()?;
        s.is_truthy()?.then_some(s)
    } else {
        None
    };
    let root = state
        .getattr("reader")?
        .call_method1("directory", (state.getattr("run_dir")?, name))?;
    if root.is_none() {
        return error(handler, 404, "unknown run");
    }
    // The report worker checks completion before rendering and delivery.
    let receipt = match module.call_method1("deliver_report", (root,)) {
        Ok(value) => value,
        Err(e) if e.is_instance_of::<PyFileNotFoundError>(py) => {
            return error(handler, 503, "pdf_unavailable")
        }
        Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
            return error(handler, 503, "pdf_generation_failed")
        }
        Err(e) => return relay_error(handler, e),
    };
    let result = PyDict::new(py);
    result.set_item("ok", true)?;
    result.set_item("password", receipt.get_item(0)?)?;
    result.set_item("filename", receipt.get_item(1)?)?;
    send_json(handler, 200, &result, None)
}

pub(super) fn event(handler: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let body = handler.call_method0("_read_body")?;
    let event = body.call_method1("get", ("event",))?;
    if event.is_instance_of::<PyString>() {
        let plan = policy(handler)?
            .get_item("events")?
            .call_method1("get", (event.call_method0("strip")?,))?;
        if plan.is_truthy()? {
            py.import("strix.telemetry")?
                .getattr("posthog")?
                .call_method1("viewer_interaction", (plan, body))?;
        }
    }
    handler.call_method1("send_response", (204,))?;
    handler.call_method0("end_headers")?;
    Ok(())
}
