//! One deadline per SDK stream. Timer callbacks cancel the current task
//! with a diagnostic reason. Only our own cancellation becomes a timeout.
use pyo3::{
    exceptions::{PyRuntimeError, PyTimeoutError},
    prelude::*,
    types::PyDict,
};
use std::time::Instant;

type Limit = (f64, f64, &'static str);

fn next_limit(
    first: Option<f64>,
    idle: Option<f64>,
    total: Option<f64>,
    elapsed: f64,
) -> Option<Limit> {
    let gap = if let Some(t) = first {
        Some((t, t, "stream_first_event_timeout"))
    } else {
        idle.map(|t| (t, t, "stream_idle_timeout"))
    };
    let remaining = total.map(|t| ((t - elapsed).max(0.0), t, "stream_total_timeout"));
    match (gap, remaining) {
        (Some(a), Some(b)) => Some(if b < a { b } else { a }),
        _ => gap.or(remaining),
    }
}

struct Timer {
    task: Py<PyAny>,
    handle: Py<PyAny>,
    before: u64,
    reason: &'static str,
    seconds: f64,
    expired: bool,
}

#[pyclass(module = "strix.config")]
pub(super) struct StreamDeadline {
    started: Instant,
    first: Option<f64>,
    idle: Option<f64>,
    total: Option<f64>,
    prefix: String,
    timer: Option<Timer>,
}

#[pymethods]
impl StreamDeadline {
    #[new]
    fn new(first: Option<f64>, idle: Option<f64>, total: Option<f64>, prefix: String) -> Self {
        Self {
            started: Instant::now(),
            first,
            idle,
            total,
            prefix,
            timer: None,
        }
    }

    fn __enter__(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let mut deadline = slf.borrow_mut();
        if deadline.timer.is_some() {
            return Err(PyRuntimeError::new_err("Stream timer already armed"));
        }
        let Some((wait, seconds, reason)) = next_limit(
            deadline.first.take(),
            deadline.idle,
            deadline.total,
            deadline.started.elapsed().as_secs_f64(),
        ) else {
            return Ok(());
        };
        let api = py.import("asyncio")?;
        let task = api.call_method0("current_task")?;
        let before = task.call_method0("cancelling")?.extract()?;
        let handle = api
            .call_method0("get_running_loop")?
            .call_method1("call_later", (wait, slf))?;
        deadline.timer = Some(Timer {
            task: task.unbind(),
            handle: handle.unbind(),
            before,
            reason,
            seconds,
            expired: false,
        });
        Ok(())
    }

    fn __call__(&mut self, py: Python<'_>) -> PyResult<()> {
        if let Some(timer) = &mut self.timer {
            timer.expired = true;
            let kwargs = PyDict::new(py);
            kwargs.set_item("msg", format!("{}{}", self.prefix, timer.reason))?;
            timer
                .task
                .bind(py)
                .call_method("cancel", (), Some(&kwargs))?;
        }
        Ok(())
    }

    fn __exit__(
        &mut self,
        _kind: &Bound<'_, PyAny>,
        exc: &Bound<'_, PyAny>,
        _traceback: &Bound<'_, PyAny>,
    ) -> PyResult<()> {
        let Some(timer) = self.timer.take() else {
            return Ok(());
        };
        let py = exc.py();
        timer.handle.bind(py).call_method0("cancel")?;
        if timer.expired && !exc.is_none() {
            let outstanding = timer
                .task
                .bind(py)
                .call_method0("uncancel")?
                .extract::<u64>()?;
            if outstanding <= timer.before
                && exc.is_instance(&py.import("asyncio")?.getattr("CancelledError")?)?
            {
                let err = PyTimeoutError::new_err(format!(
                    "model stream hit {} ({:.0}s)",
                    timer.reason, timer.seconds
                ));
                err.value(py).setattr("__suppress_context__", true)?;
                return Err(err);
            }
        }
        Ok(())
    }

    fn __traverse__(
        &self,
        visit: pyo3::class::gc::PyVisit<'_>,
    ) -> Result<(), pyo3::class::gc::PyTraverseError> {
        if let Some(timer) = &self.timer {
            visit.call(&timer.handle)?;
            visit.call(&timer.task)?;
        }
        Ok(())
    }
}

#[test]
fn first_event_replaces_idle_but_never_extends_the_total() {
    assert_eq!(next_limit(None, None, None, 10.), None);
    assert_eq!(
        next_limit(Some(4.), Some(1.), Some(20.), 2.),
        Some((4., 4., "stream_first_event_timeout"))
    );
    assert_eq!(
        next_limit(None, Some(1.), Some(20.), 2.),
        Some((1., 1., "stream_idle_timeout"))
    );
    assert_eq!(
        next_limit(Some(4.), None, Some(5.), 3.),
        Some((2., 5., "stream_total_timeout"))
    );
    assert_eq!(
        next_limit(None, Some(9.), Some(5.), 8.),
        Some((0., 5., "stream_total_timeout"))
    );
}
