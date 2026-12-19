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

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<TurnToolCallLimiter>()
}
