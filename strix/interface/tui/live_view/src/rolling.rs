use super::*;
use std::collections::BTreeMap;

pub const LIMIT: usize = 10_000;

// One row per ID ordered by its most recent edit. A delta needs only the suffix.
#[derive(Default)]
pub struct Changes {
    cursor: u64,
    positions: HashMap<String, u64>,
    rows: BTreeMap<u64, Row>,
}
impl Changes {
    pub fn remove(&mut self, id: &str) {
        if let Some(position) = self.positions.remove(id) {
            self.rows.remove(&position);
        }
    }
    pub fn mark(&mut self, id: String, event: &Map<'_>) {
        if id.is_empty() {
            return;
        }
        self.remove(&id);
        self.cursor += 1;
        self.positions.insert(id, self.cursor);
        self.rows.insert(self.cursor, event.clone().unbind());
    }
}

#[pyclass(name="TuiLiveView",extends=View,module="strix.interface.tui.backend.live_view",subclass)]
pub struct RollingView;

#[pymethods]
impl RollingView {
    #[new]
    fn new(py: Python<'_>) -> PyResult<(Self, View)> {
        let mut view = View::new(py)?;
        view.changes = Some(Changes::default());
        view._history_limit = LIMIT;
        Ok((Self, view))
    }
    fn record_approval(slf: PyRefMut<'_, Self>, agent_id: &str, content: &str) -> PyResult<()> {
        let py = slf.py();
        slf.into_super()
            .chat(py, agent_id, "assistant", content, "action_approval", None)
    }
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature=(agent_id,*,name=None,model=None,effort_fraction="",parent_id=None,status=None,error_message=None))]
    fn upsert_agent(
        slf: PyRef<'_, Self>,
        agent_id: &str,
        name: Option<&str>,
        model: Option<&str>,
        effort_fraction: &str,
        parent_id: Option<&str>,
        status: Option<&str>,
        error_message: Option<&str>,
    ) -> PyResult<bool> {
        let py = slf.py();
        let fields = kw!(py,"name"=>name,"parent_id"=>parent_id,"status"=>status,"error_message"=>error_message);
        if let Some(model) = model {
            fields.set_item("model", model)?;
            fields.set_item("effort_fraction", effort_fraction)?;
        }
        slf.as_ref().update_agent(py, agent_id, &fields)
    }

    #[pyo3(signature=(*,limit=None))]
    fn event_snapshot<'p>(
        slf: PyRef<'p, Self>,
        limit: Option<isize>,
    ) -> PyResult<(u64, Bound<'p, PyList>)> {
        let py = slf.py();
        let view = slf.as_ref();
        let events = view.events.bind(py);
        let start = match limit {
            Some(n) if n > 0 => events.len().saturating_sub(n as usize),
            Some(n) => n.unsigned_abs().min(events.len()),
            None => 0,
        };
        Ok((
            view.changes.as_ref().unwrap().cursor,
            events.get_slice(start, events.len()),
        ))
    }

    fn event_changes_since<'p>(
        slf: PyRef<'p, Self>,
        cursor: i64,
    ) -> PyResult<(u64, Bound<'p, PyList>)> {
        let changes = slf.as_ref().changes.as_ref().unwrap();
        if cursor < 0 || cursor as u64 > changes.cursor {
            return Err(PyValueError::new_err(
                "event cursor is outside the available history",
            ));
        }
        let output = PyList::empty(slf.py());
        for (_, row) in changes.rows.range((cursor as u64 + 1)..) {
            output.append(row)?;
        }
        Ok((changes.cursor, output))
    }
}
