//! Count a logical call once even when both stream and final response contain it.
use super::*;
use std::collections::HashMap;

#[pyclass(module = "strix.config.tool_call_limits")]
struct TurnToolCallLimiter {
    limit: usize,
    decisions: HashMap<Option<String>, bool>,
    kept: usize,
    #[pyo3(get)]
    dropped: usize,
}

#[pymethods]
impl TurnToolCallLimiter {
    #[new]
    fn new(limit: &Bound<'_, pyo3::types::PyInt>) -> PyResult<Self> {
        // Settings accept arbitrary Python integers. No list can exceed usize::MAX.
        let limit = if limit.le(0)? {
            0
        } else if limit.gt(usize::MAX)? {
            usize::MAX
        } else {
            limit.extract()?
        };
        Ok(Self {
            limit,
            decisions: HashMap::new(),
            kept: 0,
            dropped: 0,
        })
    }

    #[getter]
    fn enabled(&self) -> bool {
        self.limit > 0
    }

    fn allow(&mut self, item: &Item<'_>) -> PyResult<bool> {
        if !self.enabled() || !is_sdk_call(item)? {
            return Ok(true);
        }
        let key = item.getattr("call_id")?.extract()?;
        Ok(*self.decisions.entry(key).or_insert_with(|| {
            if self.kept < self.limit {
                self.kept += 1;
                true
            } else {
                self.dropped += 1;
                false
            }
        }))
    }

    fn filter_items<'p>(&mut self, items: &Item<'p>) -> PyResult<Bound<'p, PyList>> {
        let result = PyList::empty(items.py());
        for item in items.try_iter()? {
            let item = item?;
            if self.allow(&item)? {
                result.append(item)?;
            }
        }
        Ok(result)
    }
}

// The SDK adapter keeps asynchronous iteration on the caller's task. Each
// response, including a streamed one, gets its own independent counter.
#[pyclass(module = "strix.config.tool_call_limits", subclass)]
struct ResponseLimits {
    #[pyo3(get)]
    _inner: Py<PyAny>,
    #[pyo3(get)]
    _max_tool_calls_per_turn: Py<PyAny>,
    #[pyo3(get)]
    _stream_idle_timeout: Option<f64>,
    #[pyo3(get)]
    _first_event_timeout: Option<f64>,
    #[pyo3(get)]
    _total_timeout: Option<f64>,
}

// Both SDK entry points must apply identical history repair and limits.
// The Python coroutine and async generator keep provider context variables,
// cancellation and early generator finalization on the consuming task.
#[pymethods]
impl ResponseLimits {
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(system_instructions,input,model_settings,tools,output_schema,handoffs,tracing,*,previous_response_id,conversation_id,prompt))]
    fn get_response<'p>(
        slf: &Bound<'p, Self>,
        system_instructions: &Item<'p>,
        input: &Item<'p>,
        model_settings: &Item<'p>,
        tools: &Item<'p>,
        output_schema: &Item<'p>,
        handoffs: &Item<'p>,
        tracing: &Item<'p>,
        previous_response_id: &Item<'p>,
        conversation_id: &Item<'p>,
        prompt: &Item<'p>,
    ) -> PyResult<Item<'p>> {
        let options = PyDict::new(slf.py());
        options.set_item("previous_response_id", previous_response_id)?;
        options.set_item("conversation_id", conversation_id)?;
        options.set_item("prompt", prompt)?;
        slf.call_method1(
            "_response",
            (
                system_instructions,
                input,
                model_settings,
                (tools, output_schema, handoffs, tracing),
                options,
            ),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(system_instructions,input,model_settings,tools,output_schema,handoffs,tracing,*,previous_response_id,conversation_id,prompt))]
    fn stream_response<'p>(
        slf: &Bound<'p, Self>,
        system_instructions: &Item<'p>,
        input: &Item<'p>,
        model_settings: &Item<'p>,
        tools: &Item<'p>,
        output_schema: &Item<'p>,
        handoffs: &Item<'p>,
        tracing: &Item<'p>,
        previous_response_id: &Item<'p>,
        conversation_id: &Item<'p>,
        prompt: &Item<'p>,
    ) -> PyResult<Item<'p>> {
        let options = PyDict::new(slf.py());
        options.set_item("previous_response_id", previous_response_id)?;
        options.set_item("conversation_id", conversation_id)?;
        options.set_item("prompt", prompt)?;
        slf.call_method1(
            "_events",
            (
                system_instructions,
                input,
                model_settings,
                (tools, output_schema, handoffs, tracing),
                options,
            ),
        )
    }
    fn close<'p>(&self, py: Python<'p>) -> PyResult<Item<'p>> {
        self._inner.bind(py).call_method0("close")
    }

    fn _prepare_response<'p>(
        slf: &Bound<'p, Self>,
        system: &Item<'p>,
        input: &Item<'p>,
        settings: &Item<'p>,
        rest: &Bound<'p, pyo3::types::PyTuple>,
        options: &Bound<'p, PyDict>,
        stream: bool,
    ) -> PyResult<(Item<'p>, Item<'p>)> {
        let py = slf.py();
        let (system, input, guard) = Self::_guard_history(slf, system, input, settings)?;
        let args = pyo3::types::PyTuple::new(
            py,
            [
                system,
                input,
                settings.clone(),
                rest.get_item(0)?,
                rest.get_item(1)?,
                rest.get_item(2)?,
                rest.get_item(3)?,
            ],
        )?;
        let method = if stream {
            "stream_response"
        } else {
            "get_response"
        };
        let result = slf
            .getattr("_inner")?
            .call_method(method, args, Some(options))?;
        let result = if stream {
            guard.timed(&result)?
        } else {
            result
        };
        Ok((Bound::new(py, guard)?.into_any(), result))
    }

    #[new]
    #[pyo3(signature=(inner,*,max_tool_calls_per_turn=None,stream_idle_timeout=None,first_event_timeout=None,total_timeout=None))]
    fn new(
        py: Python<'_>,
        inner: Py<PyAny>,
        max_tool_calls_per_turn: Option<Py<pyo3::types::PyInt>>,
        stream_idle_timeout: Option<f64>,
        first_event_timeout: Option<f64>,
        total_timeout: Option<f64>,
    ) -> PyResult<Self> {
        Ok(Self {
            _inner: inner,
            _max_tool_calls_per_turn: match max_tool_calls_per_turn {
                Some(value) => value.into_any(),
                None => 0i32.into_pyobject(py)?.into_any().unbind(),
            },
            _stream_idle_timeout: stream_idle_timeout,
            _first_event_timeout: first_event_timeout,
            _total_timeout: total_timeout,
        })
    }

    fn get_retry_advice<'p>(&self, py: Python<'p>, request: &Item<'p>) -> PyResult<Item<'p>> {
        self._inner
            .bind(py)
            .call_method1("get_retry_advice", (request,))
    }

    /// Allocate fresh counters for every response, even when the model is
    /// shared by simultaneous streams. Index IDs before splitting the prefix.
    fn _guard_history<'p>(
        slf: &Bound<'p, Self>,
        system_instructions: &Item<'p>,
        model_input: &Item<'p>,
        model_settings: &Item<'p>,
    ) -> PyResult<(Item<'p>, Item<'p>, ResponseGuard)> {
        let py = slf.py();
        let clean = sanitize_input(model_input)?;
        let rewriter = Py::new(py, ids::TurnCallIdRewriter::new(&clean)?)?;
        let (system, history) = split_model_prefix(system_instructions, &clean, model_settings)?;
        let limiter = Py::new(py, slf.borrow()._limiter(py)?)?;
        Ok((
            system,
            history,
            ResponseGuard {
                limits: slf.clone().unbind(),
                rewriter,
                limiter,
            },
        ))
    }

    fn _limiter(&self, py: Python<'_>) -> PyResult<TurnToolCallLimiter> {
        TurnToolCallLimiter::new(self._max_tool_calls_per_turn.bind(py).cast()?)
    }

    fn _log_dropped(&self, py: Python<'_>, limiter: &TurnToolCallLimiter) -> PyResult<()> {
        if limiter.dropped > 0 {
            py.import("strix.config.models")?
                .getattr("logger")?
                .call_method1(
                    "warning",
                    (
                        "dropped %d tool call(s) past the per-response limit of %d",
                        limiter.dropped,
                        &self._max_tool_calls_per_turn,
                    ),
                )?;
        }
        Ok(())
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self._max_tool_calls_per_turn)?;
        visit.call(&self._inner)
    }
}

#[pyfunction]
fn sanitize_input<'p>(model_input: &Item<'p>) -> PyResult<Item<'p>> {
    arguments::repair_input(&ids::dedupe_input(model_input)?)
}

#[pyfunction]
fn split_model_prefix<'p>(
    system_instructions: &Item<'p>,
    model_input: &Item<'p>,
    model_settings: &Item<'p>,
) -> PyResult<(Item<'p>, Item<'p>)> {
    let py = model_input.py();
    let marker = py.import("strix.config.models")?.getattr("CACHE_POINT")?;
    py.import("strix.llm.context_budget")?
        .call_method1(
            "split_cached_prefix",
            (system_instructions, model_input, model_settings, marker),
        )?
        .extract()
}

#[pyclass(module = "strix.config.tool_call_limits")]
struct ResponseGuard {
    limits: Py<ResponseLimits>,
    rewriter: Py<ids::TurnCallIdRewriter>,
    limiter: Py<TurnToolCallLimiter>,
}

#[pymethods]
impl ResponseGuard {
    fn finish<'p>(&self, response: &Item<'p>) -> PyResult<Item<'p>> {
        let py = response.py();
        let items = py
            .get_type::<PyList>()
            .call1((response.getattr("output")?,))?;
        let rewritten = self.rewriter.try_borrow_mut(py)?.rewrite_items(&items)?;
        let output = self.limiter.try_borrow_mut(py)?.filter_items(&rewritten)?;
        response.setattr("output", output)?;
        self.complete(py)?;
        Ok(response.clone())
    }

    fn event<'p>(&self, event: &Item<'p>) -> PyResult<Option<Item<'p>>> {
        let py = event.py();
        guard_event(event, self.rewriter.bind(py), self.limiter.bind(py))
    }

    fn timed<'p>(&self, stream: &Item<'p>) -> PyResult<Item<'p>> {
        let py = stream.py();
        let limits = self.limits.borrow(py);
        let opts = PyDict::new(py);
        opts.set_item("idle", limits._stream_idle_timeout)?;
        opts.set_item("first_event", limits._first_event_timeout)?;
        opts.set_item("total", limits._total_timeout)?;
        py.import("strix.config.models")?
            .call_method("_with_timeouts", (stream,), Some(&opts))
    }

    fn complete(&self, py: Python<'_>) -> PyResult<()> {
        self.limits
            .borrow(py)
            ._log_dropped(py, &self.limiter.borrow(py))
    }
    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.limits)?;
        visit.call(&self.rewriter)?;
        visit.call(&self.limiter)
    }
}

fn updated<'p>(value: &Item<'p>, key: &str, new: &Item<'p>) -> PyResult<Item<'p>> {
    let changes = PyDict::new(value.py());
    changes.set_item(key, new)?;
    let kwargs = PyDict::new(value.py());
    kwargs.set_item("update", changes)?;
    value.call_method("model_copy", (), Some(&kwargs))
}

/// Apply the same cap to incremental items and the final response. Keep
/// identity for unchanged SDK events, including unrecognized event kinds.
#[pyfunction]
fn guard_event<'p>(
    event: &Item<'p>,
    rewriter: &Item<'p>,
    limiter: &Item<'p>,
) -> PyResult<Option<Item<'p>>> {
    let py = event.py();
    let types = py.import("openai.types.responses")?;
    if event.is_instance(&types.getattr("ResponseOutputItemAddedEvent")?)?
        || event.is_instance(&types.getattr("ResponseOutputItemDoneEvent")?)?
    {
        let item = event.getattr("item")?;
        let rewritten =
            rewriter.call_method1("rewrite_item", (&item, event.getattr("output_index")?))?;
        if !limiter.call_method1("allow", (&rewritten,))?.is_truthy()? {
            return Ok(None);
        }
        if !rewritten.is(&item) {
            return updated(event, "item", &rewritten).map(Some);
        }
    } else if event.is_instance(&types.getattr("ResponseCompletedEvent")?)? {
        let response = event.getattr("response")?;
        let items = py
            .get_type::<PyList>()
            .call1((response.getattr("output")?,))?;
        let rewritten = rewriter.call_method1("rewrite_items", (&items,))?;
        let allowed = limiter.call_method1("filter_items", (rewritten,))?;
        if allowed.ne(&items)? {
            let filtered = updated(&response, "output", &allowed)?;
            return updated(event, "response", &filtered).map(Some);
        }
    }
    Ok(Some(event.clone()))
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<ResponseLimits>()?;
    m.add_class::<ResponseGuard>()?;
    m.add_function(wrap_pyfunction!(sanitize_input, m)?)?;
    m.add_function(wrap_pyfunction!(split_model_prefix, m)?)?;
    m.add_function(wrap_pyfunction!(guard_event, m)?)?;
    m.add_class::<TurnToolCallLimiter>()
}
