//! Cancellation-safe ownership of an asyncio lock on its originating loop.
use crate::await_sdk::wait;
use pyo3::prelude::*;
type Object = Py<PyAny>;

// An acquire can finish immediately before cancellation reaches our Rust
// continuation. Check the actual task result before releasing ownership.
pub(crate) struct WriteLock {
    lock: Object,
    acquire: Object,
}
impl Drop for WriteLock {
    fn drop(&mut self) {
        Python::attach(|py| {
            let task = self.acquire.bind(py);
            if task
                .call_method0("result")
                .and_then(|v| v.is_truthy())
                .unwrap_or(false)
            {
                let _ = self.lock.bind(py).call_method0("release");
            }
        });
    }
}

pub(crate) async fn acquire(lock: Object) -> PyResult<WriteLock> {
    let guard = Python::attach(|py| -> PyResult<_> {
        let acquire = py
            .import("asyncio")?
            .call_method1("ensure_future", (lock.call_method0(py, "acquire")?,))?;
        Ok(WriteLock {
            lock,
            acquire: acquire.unbind(),
        })
    })?;
    wait(Python::attach(|py| guard.acquire.clone_ref(py))).await?;
    Ok(guard)
}
