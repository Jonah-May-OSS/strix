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

#[pymethods]
impl ResponseLimits {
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
    m.add_function(wrap_pyfunction!(guard_event, m)?)?;
    m.add_class::<TurnToolCallLimiter>()
}
