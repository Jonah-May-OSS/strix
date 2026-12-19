//! Timing and event construction for one SDK attempt. Task-local reply
//! binding and the async iterator lifetime stay with the Python caller.
use super::*;

#[pyclass(name = "_RequestAttempt", module = "strix.telemetry.diagnostics")]
pub(super) struct Attempt {
    started: Py<PyAny>,
    monotonic: f64,
    streaming: bool,
    first: Option<f64>,
    abandoned_only: bool,
    // For ordinary calls this is the measured metadata. Only the cancellation
    // fallback defers measurement until the callback is actually needed.
    request: Py<PyAny>,
}

fn clock(py: Python<'_>) -> PyResult<f64> {
    py.import("time")?.call_method0("monotonic")?.extract()
}

// Snapshot usage before the stream event is yielded to the consumer.
#[pyfunction]
pub(super) fn _completed_metadata<'p>(event: &Obj<'p>) -> PyResult<Obj<'p>> {
    let raw = event.getattr("response")?;
    let fields = fields!(event.py(),"reason"=>_openai_finish_reason(event)?,"usage"=>_stream_response(&raw)?,"raw"=>raw);
    Ok(fields.into_any())
}

#[pymethods]
impl Attempt {
    #[new]
    fn new(measure: &Obj<'_>, streaming: bool, abandoned_only: bool) -> PyResult<Self> {
        let py = measure.py();
        let dt = py.import("datetime")?;
        let started = dt
            .getattr("datetime")?
            .call_method1("now", (dt.getattr("UTC")?,))?
            .unbind();
        let monotonic = clock(py)?;
        let request = if abandoned_only {
            measure.clone()
        } else {
            measure.call0()?
        };
        Ok(Self {
            started,
            monotonic,
            streaming,
            first: None,
            abandoned_only,
            request: request.unbind(),
        })
    }

    fn observe(&mut self, py: Python<'_>) -> PyResult<()> {
        if self.first.is_none() {
            self.first = Some(clock(py)?);
        }
        Ok(())
    }

    #[pyo3(signature=(source,reply,*,response=None,completed=None,exc=None))]
    fn finish<'p>(
        &self,
        source: &Obj<'p>,
        reply: &Obj<'p>,
        response: Option<&Obj<'p>>,
        completed: Option<&Obj<'p>>,
        exc: Option<&Obj<'p>>,
    ) -> PyResult<()> {
        let py = source.py();
        let absent = none(py);
        let error = exc.unwrap_or(&absent);
        let request = if self.abandoned_only {
            if !records::_is_abandonment(error)? {
                return Ok(());
            }
            self.request.bind(py).call0()?
        } else {
            self.request.bind(py).clone()
        };
        let (model, raw, reason) = if let Some(event) = completed {
            (
                event.get_item("usage")?,
                event.get_item("raw")?,
                event.get_item("reason")?.extract::<Option<String>>()?,
            )
        } else {
            (response.unwrap_or(&absent).clone(), absent.clone(), None)
        };
        let timing = records::_request_timing(
            self.started.bind(py),
            self.monotonic,
            self.streaming,
            self.first,
            reason.as_deref(),
        )?;
        let event = _openai_event(source, &timing, &request, reply, &model, &raw, error)?;
        log_module(py)?.call_method1("emit", (event,))?;
        Ok(())
    }

    fn __traverse__(
        &self,
        visit: pyo3::class::gc::PyVisit<'_>,
    ) -> Result<(), pyo3::class::gc::PyTraverseError> {
        visit.call(&self.request)?;
        visit.call(&self.started)
    }
}

#[test]
fn deferred_measurement_skips_normal_completion() -> PyResult<()> {
    Python::attach(|py| {
        let absent = none(py);
        let mut attempt = Attempt::new(&absent, true, true)?;
        attempt.observe(py)?;
        let first = attempt.first;
        attempt.observe(py)?;
        assert_eq!(first, attempt.first);
        attempt.finish(&absent, &absent, None, None, None)
    })
}
