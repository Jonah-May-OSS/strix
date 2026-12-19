//! Time each SDK attempt and scope reply metadata to the calling context.
//! The caller owns iteration and reports successful results after context reset.
use super::*;

#[pyclass(name = "_RequestAttempt", module = "strix.telemetry.diagnostics")]
pub(super) struct Attempt {
    source: Py<PyAny>,
    reply: Py<PyAny>,
    token: Option<Py<PyAny>>,
    started: Py<PyAny>,
    monotonic: f64,
    streaming: bool,
    first: Option<f64>,
    completed: Option<Py<PyAny>>,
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

fn measure(fields: &Obj<'_>) -> PyResult<Py<PyAny>> {
    Ok(_openai_request(
        &fields.get_item(0)?,
        &fields.get_item(1)?,
        &fields.get_item(2)?,
        &fields.get_item(3)?,
        &fields.get_item(4)?,
        &fields.get_item(5)?,
    )?
    .unbind())
}

#[pymethods]
impl Attempt {
    #[new]
    #[pyo3(signature=(source,fields,*,streaming))]
    fn new(source: &Obj<'_>, fields: &Bound<'_, PyTuple>, streaming: bool) -> PyResult<Self> {
        let py = source.py();
        let abandoned_only = source.getattr("_abandoned_only")?.is_truthy()?;
        let dt = py.import("datetime")?;
        let started = dt
            .getattr("datetime")?
            .call_method1("now", (dt.getattr("UTC")?,))?
            .unbind();
        let monotonic = clock(py)?;
        let request = if abandoned_only {
            fields.clone().into_any().unbind()
        } else {
            measure(fields)?
        };
        Ok(Self {
            source: source.clone().unbind(),
            reply: log_module(py)?.call_method0("HttpReply")?.unbind(),
            token: None,
            started,
            monotonic,
            streaming,
            first: None,
            completed: None,
            abandoned_only,
            request,
        })
    }

    #[pyo3(signature=(event=None))]
    fn observe(&mut self, py: Python<'_>, event: Option<&Obj<'_>>) -> PyResult<()> {
        if self.first.is_none() {
            self.first = Some(clock(py)?);
        }
        if let Some(event) = event {
            let completed = log_module(py)?.getattr("ResponseCompletedEvent")?;
            if event.is_instance(&completed)? {
                self.completed = Some(_completed_metadata(event)?.unbind());
            }
        }
        Ok(())
    }

    fn __enter__(mut slf: PyRefMut<'_, Self>) -> PyResult<PyRefMut<'_, Self>> {
        let py = slf.py();
        let token = log_module(py)?
            .getattr("_http_reply")?
            .call_method1("set", (slf.reply.bind(py),))?;
        slf.token = Some(token.unbind());
        Ok(slf)
    }

    fn __exit__(&mut self, _kind: &Obj<'_>, exc: &Obj<'_>, _traceback: &Obj<'_>) -> PyResult<()> {
        let py = exc.py();
        let outcome = if exc.is_none() {
            Ok(())
        } else {
            self.emit(py, None, None, Some(exc))
        };
        // Reset even if a diagnostic sink failed during exception handling.
        if let Some(token) = self.token.take() {
            log_module(py)?.call_method1("_reset_http_reply", (token,))?;
        }
        outcome
    }

    #[pyo3(signature=(*,response=None,completed=None))]
    fn finish(
        &self,
        py: Python<'_>,
        response: Option<&Obj<'_>>,
        completed: Option<&Obj<'_>>,
    ) -> PyResult<()> {
        self.emit(
            py,
            response,
            completed.or_else(|| self.completed.as_ref().map(|c| c.bind(py))),
            None,
        )
    }

    fn __traverse__(
        &self,
        visit: pyo3::class::gc::PyVisit<'_>,
    ) -> Result<(), pyo3::class::gc::PyTraverseError> {
        visit.call(&self.source)?;
        visit.call(&self.reply)?;
        visit.call(&self.token)?;
        visit.call(&self.completed)?;
        visit.call(&self.request)?;
        visit.call(&self.started)
    }
}

impl Attempt {
    fn emit<'p>(
        &self,
        py: Python<'p>,
        response: Option<&Obj<'p>>,
        completed: Option<&Obj<'p>>,
        exc: Option<&Obj<'p>>,
    ) -> PyResult<()> {
        let source = self.source.bind(py);
        let reply = self.reply.bind(py);
        let absent = none(py);
        let error = exc.unwrap_or(&absent);
        let request = if self.abandoned_only {
            if !records::_is_abandonment(error)? {
                return Ok(());
            }
            measure(self.request.bind(py))?.into_bound(py)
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
}

#[test]
fn deferred_measurement_skips_normal_completion() -> PyResult<()> {
    Python::attach(|py| {
        let mut attempt = Attempt {
            source: py.None(),
            reply: py.None(),
            token: None,
            started: py.None(),
            monotonic: clock(py)?,
            streaming: true,
            first: None,
            completed: None,
            abandoned_only: true,
            request: py.None(),
        };
        attempt.observe(py, None)?;
        let first = attempt.first;
        attempt.observe(py, None)?;
        assert_eq!(first, attempt.first);
        attempt.finish(py, None, None)
    })
}
