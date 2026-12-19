//! Integration checks for the installed logging API. The callback registry
//! belongs to this interpreter, so keep registry mutations serialized.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList},
};
use std::sync::Mutex;

fn with_log(
    test: impl for<'p> FnOnce(Python<'p>, &Bound<'p, PyModule>) -> PyResult<()>,
) -> PyResult<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let log = py.import("strix.llm.request_log")?;
        test(py, &log)
    })
}

#[test]
fn nested_contexts_restore_attribution_and_retries() -> PyResult<()> {
    with_log(|py, log| {
        let outer = log.call_method1("bind_call_context", ("agent-7", "Recon"))?;
        log.call_method1("set_retry_attempt", (2,))?;
        let parent = log.call_method0("current_call_context")?;
        let inner = log.call_method1("bind_call_context", ("child", py.None()))?;
        let child = log.call_method0("current_call_context")?;
        assert!(child.getattr("retry_attempt")?.eq(0)?);
        log.call_method1("reset_call_context", (inner,))?;
        assert!(parent.is(log.call_method0("current_call_context")?));
        let options = PyDict::new(py);
        options.set_item("outcome", "success")?;
        let event = log.call_method(
            "event_from_litellm",
            (PyDict::new(py), py.None(), py.None(), py.None()),
            Some(&options),
        )?;
        log.call_method1("reset_call_context", (outer,))?;
        assert!(event.getattr("agent_id")?.eq("agent-7")?);
        assert!(event.getattr("agent_name")?.eq("Recon")?);
        assert!(event.getattr("retry_attempt")?.eq(2)?);
        assert!(log
            .call_method0("current_call_context")?
            .getattr("agent_id")?
            .is_none());
        Ok(())
    })
}

#[test]
fn hooks_preserve_existing_subscribers_and_install_once() -> PyResult<()> {
    with_log(|py, log| {
        let client = py.import("httpx")?.call_method0("AsyncClient")?;
        let existing = py.import("unittest.mock")?.call_method0("AsyncMock")?;
        let hooks = client.getattr("event_hooks")?;
        for name in ["response", "request"] {
            hooks.get_item(name)?.call_method1("append", (&existing,))?;
        }
        for _ in 0..2 {
            log.call_method1("observe_http_client", (&client,))?;
        }
        let hooks = client.getattr("event_hooks")?;
        let response = hooks.get_item("response")?;
        assert_eq!(response.len()?, 2);
        assert!(response.get_item(0)?.is(&existing));
        assert!(response.get_item(1)?.is(log.getattr("record_http_reply")?));
        assert!(hooks.get_item("request")?.get_item(0)?.is(&existing));
        py.import("asyncio")?
            .call_method1("run", (client.call_method0("aclose")?,))?;
        Ok(())
    })
}

#[test]
fn install_registers_one_callback_and_observes_the_shared_client() -> PyResult<()> {
    with_log(|py, log| {
        log.call_method0("install")?;
        log.call_method0("install")?;
        let callbacks = py.import("litellm")?.getattr("callbacks")?;
        let mut count = 0;
        for cb in callbacks.try_iter()? {
            if cb?
                .get_type()
                .getattr("__name__")?
                .eq("_StrixRequestLogger")?
            {
                count += 1;
            }
        }
        assert_eq!(count, 1);
        let client = py
            .import("agents.models.openai_provider")?
            .call_method0("shared_http_client")?;
        let hooks = client.getattr("event_hooks")?.get_item("response")?;
        assert!(hooks
            .call_method1("count", (log.getattr("record_http_reply")?,))?
            .eq(1)?);
        Ok(())
    })
}

#[test]
fn malformed_callback_does_not_emit_an_event() -> PyResult<()> {
    with_log(|py, log| {
        let captured = PyList::empty(py);
        let sink = captured.getattr("append")?;
        log.call_method1("register_sink", (&sink,))?;
        let options = PyDict::new(py);
        options.set_item("outcome", "success")?;
        let patch = py
            .import("unittest.mock")?
            .getattr("patch")?
            .call_method1("object", (log.getattr("logger")?, "error"))?;
        let error = patch.call_method0("start")?;
        let result = log.call_method(
            "_dispatch",
            (py.None(), py.None(), py.None(), py.None()),
            Some(&options),
        );
        patch.call_method0("stop")?;
        log.call_method1("unregister_sink", (&sink,))?;
        result?;
        assert!(captured.is_empty());
        error.call_method0("assert_called_once")?;
        let info = error
            .getattr("call_args")?
            .getattr("kwargs")?
            .get_item("exc_info")?;
        assert!(info.is_instance_of::<pyo3::exceptions::PyAttributeError>());
        Ok(())
    })
}

#[pyfunction]
fn remove_sink(sink: &Bound<'_, PyAny>, _event: &Bound<'_, PyAny>) -> PyResult<()> {
    sink.py()
        .import("strix.llm.request_log")?
        .call_method1("unregister_sink", (sink,))?;
    Ok(())
}

#[test]
fn each_delivery_uses_a_snapshot_of_the_sinks() -> PyResult<()> {
    with_log(|py, log| {
        let captured = PyList::empty(py);
        let sink = captured.getattr("append")?;
        let unsub = py
            .import("functools")?
            .call_method1("partial", (wrap_pyfunction!(remove_sink, py)?, &sink))?;
        let options = PyDict::new(py);
        options.set_item("outcome", "success")?;
        let record = log.call_method(
            "event_from_litellm",
            (PyDict::new(py), py.None(), py.None(), py.None()),
            Some(&options),
        )?;
        log.call_method1("register_sink", (&unsub,))?;
        log.call_method1("register_sink", (&sink,))?;
        log.call_method1("register_sink", (&sink,))?;
        log.call_method1("emit", (&record,))?;
        log.call_method1("emit", (&record,))?;
        log.call_method1("unregister_sink", (&unsub,))?;
        log.call_method1("unregister_sink", (&sink,))?;
        assert_eq!(captured.len(), 1);
        assert!(captured.get_item(0)?.is(record));
        Ok(())
    })
}
