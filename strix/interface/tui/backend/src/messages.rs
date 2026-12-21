//! Local viewer message receipts. The HTTP thread may wait for a receipt,
//! but only the owning event loop writes to the transcript.
use super::*;

pub(super) fn submit<'p>(
    coordinator: &Obj<'p>,
    id: &Obj<'p>,
    message: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let data = kw!(id.py(),"from"=>"user","content"=>message,"type"=>"instruction");
    coordinator.call_method1("send", (id, data))
}

#[pyfunction]
async fn deliver(
    coordinator: Py<PyAny>,
    view: Py<PyAny>,
    id: Py<PyAny>,
    message: Py<PyAny>,
    changed: Option<Py<PyAny>>,
) -> PyResult<bool> {
    let op = Python::attach(|py| {
        submit(coordinator.bind(py), id.bind(py), message.bind(py)).map(Bound::unbind)
    })?;
    let result = await_sdk::wait(op).await?;
    Python::attach(|py| {
        if !result.bind(py).is_truthy()? {
            return Ok(false);
        }
        view.call_method1(py, "record_user_message", (id, message))?;
        if let Some(notify) = changed {
            notify.call0(py)?;
        }
        Ok(true)
    })
}

fn receipt(m: &Module<'_>, future: &Obj<'_>, blocking: bool) -> PyResult<bool> {
    let py = m.py();
    let result = if blocking {
        future.call_method("result", (), Some(&kw!(py,"timeout"=>10)))
    } else {
        future.call_method0("result")
    };
    match result.and_then(|value| value.is_truthy()) {
        Ok(delivered) => {
            if !blocking && !delivered {
                m.getattr("logger")?.call_method1(
                    "warning",
                    ("TUI user message was not persisted to the SDK session",),
                )?;
            }
            Ok(delivered)
        }
        Err(e) if e.is_instance_of::<PyException>(py) => {
            let opts = kw!(py,"exc_info"=>e.value(py));
            m.getattr("logger")?.call_method(
                "exception",
                ("TUI user message delivery failed",),
                Some(&opts),
            )?;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction(pass_module)]
fn _log_delivery_failure(m: &Module<'_>, future: &Obj<'_>) -> PyResult<()> {
    receipt(m, future, false).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
#[pyfunction(pass_module,signature=(*,coordinator,r#loop,live_view,target_agent_id,message,notify_changed=None,wait_for_delivery=false))]
fn send_user_message_to_agent(
    m: &Module<'_>,
    coordinator: &Obj<'_>,
    r#loop: &Obj<'_>,
    live_view: &Obj<'_>,
    target_agent_id: &Obj<'_>,
    message: &Obj<'_>,
    notify_changed: Option<&Obj<'_>>,
    wait_for_delivery: bool,
) -> PyResult<bool> {
    if r#loop.is_none() || r#loop.call_method0("is_closed")?.is_truthy()? {
        return Ok(false);
    }
    let op = m.call_method1(
        "deliver",
        (
            coordinator,
            live_view,
            target_agent_id,
            message,
            notify_changed,
        ),
    )?;
    let future = m
        .getattr("asyncio")?
        .call_method1("run_coroutine_threadsafe", (op, r#loop))?;
    if wait_for_delivery {
        return receipt(m, &future, true);
    }
    future.call_method1("add_done_callback", (m.getattr("_log_delivery_failure")?,))?;
    Ok(true)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "logger",
        py.import("logging")?
            .call_method1("getLogger", (m.name()?,))?,
    )?;
    m.add("asyncio", py.import("asyncio")?)?;
    export!(
        m,
        deliver,
        send_user_message_to_agent,
        _log_delivery_failure
    )
}

#[test]
fn receipts_distinguish_rejection_and_failure() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "receipts")?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let logger = mock.call0()?;
        m.add("logger", &logger)?;
        let result = mock.call0()?;
        result.getattr("result")?.setattr("return_value", false)?;
        assert!(!receipt(&m, &result, true)?);
        logger
            .getattr("warning")?
            .call_method0("assert_not_called")?;
        assert!(!receipt(&m, &result, false)?);
        logger
            .getattr("warning")?
            .call_method0("assert_called_once")?;
        result
            .getattr("result")?
            .setattr("side_effect", py.get_type::<PyValueError>())?;
        assert!(!receipt(&m, &result, true)?);
        logger
            .getattr("exception")?
            .call_method0("assert_called_once")?;
        Ok(())
    })
}
