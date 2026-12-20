//! Session health and bounded teardown. Only the name and classified
//! failure may reach the status log. The Python owner holds all references.
use super::*;
use crate::await_sdk::wait;

#[pyclass(subclass, module = "strix.tools.mcp.failures")]
#[derive(Default)]
pub(super) struct SessionHealth {
    #[pyo3(get, set)]
    _dead: bool,
    #[pyo3(get, set)]
    _closing: bool,
    #[pyo3(get, set)]
    _unavailable_until: Option<f64>,
    #[pyo3(get, set)]
    _quarantine_count: u32,
}

fn api(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.tools.mcp.session")
}
fn clock(py: Python<'_>) -> PyResult<Obj<'_>> {
    api(py)?.getattr("time")?.getattr("monotonic")
}

async fn join(task: Py<PyAny>) -> PyResult<()> {
    if let Err(err) = wait(task).await {
        Python::attach(|py| {
            if err.is_instance_of::<pyo3::exceptions::PyException>(py)
                || err.is_instance(py, &py.import("asyncio")?.getattr("CancelledError")?)
            {
                Ok(())
            } else {
                Err(err)
            }
        })?;
    }
    Ok(())
}

#[pymethods]
impl SessionHealth {
    #[new]
    #[pyo3(signature=(*_args,**_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        Self::default()
    }

    /// New and adopted sessions share one set of health defaults. The Python
    /// dictionary owns callbacks and futures so cycles remain visible to GC.
    fn _init_health(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        *slf.borrow_mut() = Self::default();
        slf.setattr("_pending", pyo3::types::PySet::empty(py)?)?;
        slf.setattr("_on_dead", py.None())?;
        slf.setattr("_recorder", py.None())?;
        let opts = PyDict::new(py);
        opts.set_item("reason", "connection unavailable")?;
        slf.setattr(
            "_last_failure",
            api(py)?.call_method("FailureInfo", ("unknown",), Some(&opts))?,
        )
    }

    /// Escalate repeated failures to a permanent offline state on the third
    /// quarantine, after cleanup completes on the transport's owning task.
    fn _record_quarantine(
        slf: &Bound<'_, Self>,
        failure: &Obj<'_>,
        attempt: usize,
    ) -> PyResult<()> {
        let count = {
            let mut state = slf.borrow_mut();
            state._quarantine_count = state._quarantine_count.saturating_add(1);
            state._quarantine_count
        };
        if count >= 3 {
            return Self::_mark_dead(slf, Some(failure), attempt);
        }
        let delay = if count == 1 { 30.0 } else { 60.0 };
        let py = slf.py();
        let until = clock(py)?.call0()?.extract::<f64>()? + delay;
        slf.borrow_mut()._unavailable_until = Some(until);
        log_status(
            &api(py)?.getattr("logger")?,
            &Self::name(slf)?.extract::<String>()?,
            failure,
            "quarantine",
            attempt,
            delay,
        )
    }

    #[getter]
    fn name<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        slf.getattr("_name")
    }
    #[getter]
    fn server<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        slf.getattr("_server")
    }
    /// Private configuration may carry secrets. Never include it in repr.
    #[getter]
    fn config<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        slf.getattr("_config")
    }
    #[getter]
    fn is_dead(slf: &Bound<'_, Self>) -> PyResult<bool> {
        Ok(slf.borrow()._dead)
    }
    #[getter]
    fn is_unavailable(slf: &Bound<'_, Self>) -> PyResult<bool> {
        if Self::is_dead(slf)? {
            return Ok(false);
        }
        let until = slf.getattr("_unavailable_until")?;
        Ok(!until.is_none() && clock(slf.py())?.call0()?.lt(until)?)
    }
    fn __repr__(slf: &Bound<'_, Self>) -> PyResult<String> {
        session_label(&Self::name(slf)?, &slf.getattr("_dead")?)
    }

    fn _unavailable_message(slf: &Bound<'_, Self>) -> PyResult<String> {
        unavailable_message(
            &Self::name(slf)?,
            &slf.getattr("_last_failure")?,
            slf.getattr("_unavailable_until")?.extract()?,
            &clock(slf.py())?,
        )
    }
    fn set_on_dead(slf: &Bound<'_, Self>, callback: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_on_dead", callback)
    }

    /// Set the flag before invoking the one-shot callback to prevent reentry.
    #[pyo3(signature=(failure=None,*,attempt=1))]
    fn _mark_dead(
        slf: &Bound<'_, Self>,
        failure: Option<&Obj<'_>>,
        attempt: usize,
    ) -> PyResult<()> {
        if Self::is_dead(slf)? {
            return Ok(());
        }
        let py = slf.py();
        let failure = match failure {
            Some(v) if v.is_truthy()? => v.clone(),
            _ => slf.getattr("_last_failure")?,
        };
        {
            let mut state = slf.borrow_mut();
            state._dead = true;
            state._unavailable_until = None;
        }
        let logger = api(py)?.getattr("logger")?;
        let name = Self::name(slf)?;
        log_status(
            &logger,
            &name.extract::<String>()?,
            &failure,
            "offline",
            attempt,
            0.0,
        )?;
        let callback = slf.getattr("_on_dead")?;
        if !callback.is_none() {
            if let Err(err) = callback.call0() {
                if !err.is_instance_of::<pyo3::exceptions::PyException>(py) {
                    return Err(err);
                }
                let opts = PyDict::new(py);
                opts.set_item("exc_info", err.value(py))?;
                logger.call_method(
                    "exception",
                    ("MCP on_dead callback for %r failed", name),
                    Some(&opts),
                )?;
            }
        }
        Ok(())
    }

    fn _report_ready(slf: &Bound<'_, Self>, value: bool) -> PyResult<()> {
        let ready = slf.getattr("_ready")?;
        if !ready.is_none() && !ready.call_method0("done")?.is_truthy()? {
            ready.call_method1("set_result", (value,))?;
        }
        Ok(())
    }
    fn _fail_pending(slf: &Bound<'_, Self>) -> PyResult<()> {
        let pending = slf.getattr("_pending")?;
        let opts = PyDict::new(slf.py());
        opts.set_item("dead", true)?;
        for future in pending.try_iter()? {
            let future = future?;
            if !future.call_method0("done")?.is_truthy()? {
                let outcome = api(slf.py())?.call_method("_Outcome", (), Some(&opts))?;
                future.call_method1("set_result", (outcome,))?;
            }
        }
        pending.call_method0("clear")?;
        Ok(())
    }

    /// Send a shutdown sentinel only after successful readiness. Otherwise
    /// interrupt the unfinished connection. Cleanup stays on its owning task.
    async fn _close_supervisor(slf: Py<Self>) -> PyResult<()> {
        let (task, queue) = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let task = owner.getattr("_task")?;
            let mut drain = None;
            if !task.call_method0("done")?.is_truthy()? {
                let ready = owner.getattr("_ready")?;
                let queue = owner.getattr("_queue")?;
                if !ready.is_none()
                    && ready.call_method0("done")?.is_truthy()?
                    && !ready.call_method0("cancelled")?.is_truthy()?
                    && ready.call_method0("result")?.is_truthy()?
                    && !queue.is_none()
                {
                    drain = Some(queue.unbind());
                } else {
                    task.call_method0("cancel")?;
                }
            }
            Ok((task.unbind(), drain))
        })?;
        if let Some(queue) = queue {
            let enqueue = async {
                wait(Python::attach(|py| {
                    queue.call_method1(py, "put", (py.None(),))
                })?)
                .await
            }
            .await;
            if let Err(err) = enqueue {
                if !Python::attach(|py| err.is_instance_of::<pyo3::exceptions::PyException>(py)) {
                    return Err(err);
                }
            }
            let bounded = Python::attach(|py| {
                py.import("asyncio")?
                    .call_method1("wait_for", (&task, api(py)?.getattr("_SHUTDOWN_TIMEOUT")?))
                    .map(Bound::unbind)
            })?;
            join(bounded).await?;
        }
        join(task).await
    }
}
