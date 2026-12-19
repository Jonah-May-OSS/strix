//! Await a Python operation on its own running loop. A dropped Rust future
//! cancels its child. Retrieving result() also observes exceptions on teardown.
use futures_channel::oneshot;
use pyo3::prelude::*;

type Answer = PyResult<Py<PyAny>>;
#[pyclass]
struct Completion(Option<oneshot::Sender<Answer>>);

#[pymethods]
impl Completion {
    fn __call__(&mut self, task: &Bound<'_, PyAny>) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(task.call_method0("result").map(Bound::unbind));
        }
    }
}

struct Pending(Py<PyAny>);
impl Drop for Pending {
    fn drop(&mut self) {
        Python::attach(|py| {
            let task = self.0.bind(py);
            if task
                .call_method0("done")
                .and_then(|v| v.is_truthy())
                .is_ok_and(|v| !v)
            {
                let _ = task.call_method0("cancel");
            }
        });
    }
}

pub async fn wait(operation: Py<PyAny>) -> Answer {
    let (task, rx) = Python::attach(|py| -> PyResult<_> {
        let task = py
            .import("asyncio")?
            .call_method1("ensure_future", (operation,))?;
        let (tx, rx) = oneshot::channel();
        task.call_method1(
            "add_done_callback",
            (Bound::new(py, Completion(Some(tx)))?,),
        )?;
        Ok((Pending(task.unbind()), rx))
    })?;
    let result = rx
        .await
        .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("SDK callback dropped"))?;
    drop(task);
    result
}
