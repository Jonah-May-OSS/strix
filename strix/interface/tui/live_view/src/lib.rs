#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

mod rolling;
mod sdk;
use rolling::{Changes, RollingView};
use std::collections::HashMap;

type Row = Py<PyDict>;
// Keep the UTC clock per view. Repeated module lookup dominates short transcript rows.
struct Clock {
    now: Py<PyAny>,
    utc: Py<PyAny>,
}
impl Clock {
    fn new(py: Python<'_>) -> PyResult<Self> {
        let dt = py.import("datetime")?;
        Ok(Self {
            now: dt.getattr("datetime")?.getattr("now")?.unbind(),
            utc: dt.getattr("UTC")?.unbind(),
        })
    }
    fn stamp<'p>(&self, py: Python<'p>) -> PyResult<Obj<'p>> {
        self.now
            .bind(py)
            .call1((&self.utc,))?
            .call_method0(pyo3::intern!(py, "isoformat"))
    }
    fn timestamp<'p>(&self, py: Python<'p>, saved: Option<String>) -> PyResult<Obj<'p>> {
        match saved.filter(|s| !s.is_empty()) {
            Some(value) => Ok(PyString::new(py, &value).into_any()),
            None => self.stamp(py),
        }
    }
}

#[pyclass(
    name = "TuiLiveView",
    module = "strix.interface.tui.live_view",
    dict,
    subclass
)]
pub struct View {
    clock: Clock,
    #[pyo3(get)]
    agents: Row,
    #[pyo3(get)]
    events: Py<PyList>,
    #[pyo3(get, set)]
    _history_limit: usize,
    #[pyo3(get)]
    _next_event_id: usize,
    open: HashMap<String, Row>,
    calls: HashMap<(String, String), Row>,
    instruction: Option<String>,
    instruction_at: Option<String>,
    shown: bool,
    changes: Option<Changes>,
}

impl View {
    fn append<'p>(
        &mut self,
        py: Python<'p>,
        agent: &str,
        kind: &str,
        data: &Obj<'p>,
        timestamp: Option<String>,
    ) -> PyResult<Map<'p>> {
        let time = self.clock.timestamp(py, timestamp)?;
        let id = format!("{}_{}", kind, self._next_event_id);
        let event = kw!(py,"id"=>&id,"type"=>kind,"agent_id"=>agent,"timestamp"=>time,"version"=>0,"data"=>data);
        self._next_event_id += 1;
        let events = self.events.bind(py);
        events.append(&event)?;
        if let Some(changes) = &mut self.changes {
            changes.mark(id, &event);
            if events.len() > rolling::LIMIT {
                let removed = events.call_method1("pop", (0,))?;
                changes.remove(&removed.get_item("id")?.extract::<String>()?);
                self.open.retain(|_, v| !v.bind(py).is(&removed));
                self.calls.retain(|_, v| !v.bind(py).is(&removed));
            }
        }
        Ok(event)
    }

    fn bump(&mut self, event: &Map<'_>, timestamp: Option<String>) -> PyResult<()> {
        let time = self.clock.timestamp(event.py(), timestamp)?;
        event.set_item("version", get(event, "version")?.extract::<u64>()? + 1)?;
        event.set_item("timestamp", time)?;
        if let Some(changes) = &mut self.changes {
            changes.mark(get(event, "id")?.extract()?, event);
        }
        Ok(())
    }

    fn chat(
        &mut self,
        py: Python<'_>,
        agent: &str,
        role: &str,
        content: &str,
        source: &str,
        time: Option<String>,
    ) -> PyResult<()> {
        let data = kw!(py,"role"=>role,"content"=>content,"metadata"=>kw!(py,"source"=>source));
        self.append(py, agent, "chat", &data, time)?;
        Ok(())
    }

    fn assistant(
        &mut self,
        py: Python<'_>,
        agent: &str,
        content: &str,
        finished: bool,
    ) -> PyResult<()> {
        if content.is_empty() {
            return Ok(());
        }
        if let Some(existing) = self.open.get(agent) {
            let event = existing.bind(py).clone();
            let data = get(&event, "data")?;
            if finished {
                data.set_item("content", content)?;
                data.get_item("metadata")?.set_item("streaming", false)?;
                self.open.remove(agent);
            } else {
                data.set_item("content", format!("{}{content}", field(&data, "content")?))?;
            }
            self.bump(&event, None)?;
        } else {
            let data = kw!(py,"role"=>"assistant","content"=>content,"metadata"=>kw!(py,"source"=>"sdk_stream","streaming"=>!finished));
            let event = self.append(py, agent, "chat", &data, None)?;
            if !finished {
                self.open.insert(agent.to_owned(), event.unbind());
            }
        }
        Ok(())
    }

    fn update_agent(&self, py: Python<'_>, agent: &str, fields: &Map<'_>) -> PyResult<bool> {
        let agents = self.agents.bind(py);
        let bounded = self.changes.is_some();
        let old = agents.get_item(agent)?;
        let is_new = old.is_none();
        let current = match old {
            Some(v) => v.cast_into::<PyDict>()?,
            None => {
                let ts = self.clock.stamp(py)?;
                let row = kw!(py,"id"=>agent,"name"=>agent,"parent_id"=>py.None(),"status"=>"running","created_at"=>&ts,"updated_at"=>&ts);
                agents.set_item(agent, &row)?;
                row
            }
        };
        let mut changed = is_new;
        for (key, value) in fields.iter() {
            let key = key.extract::<String>()?;
            if key == "error_message" && bounded {
                if value.is_none() && current.contains(&key)? {
                    current.del_item(&key)?;
                    changed = true;
                }
                if !value.is_truthy()? {
                    continue;
                }
            }
            if value.is_none()
                || (bounded
                    && is_new
                    && matches!(key.as_str(), "name" | "status")
                    && !value.is_truthy()?)
            {
                continue;
            }
            if !current.contains(&key)? || get(&current, &key)?.ne(&value)? {
                current.set_item(key, value)?;
                changed = true;
            }
        }
        if !is_new && (changed || !bounded) {
            current.set_item("updated_at", self.clock.stamp(py)?)?;
        }
        Ok(changed)
    }
}

#[pymethods]
impl View {
    #[new]
    fn new(py: Python<'_>) -> PyResult<Self> {
        Ok(Self {
            clock: Clock::new(py)?,
            agents: PyDict::new(py).unbind(),
            events: PyList::empty(py).unbind(),
            _history_limit: 0,
            _next_event_id: 1,
            open: HashMap::new(),
            calls: HashMap::new(),
            instruction: None,
            instruction_at: None,
            shown: false,
            changes: None,
        })
    }

    #[pyo3(signature=(agent_id,*,name=None,parent_id=None,status=None,error_message=None))]
    fn upsert_agent(
        &self,
        py: Python<'_>,
        agent_id: &str,
        name: Option<&str>,
        parent_id: Option<&str>,
        status: Option<&str>,
        error_message: Option<&str>,
    ) -> PyResult<()> {
        self.update_agent(py,agent_id,&kw!(py,"name"=>name,"parent_id"=>parent_id,"status"=>status,"error_message"=>error_message))?;
        Ok(())
    }

    #[pyo3(signature=(text,*,timestamp=None))]
    fn set_user_instruction(
        &mut self,
        py: Python<'_>,
        text: Option<&str>,
        timestamp: Option<String>,
    ) -> PyResult<()> {
        if let Some(s) = text.map(str::trim).filter(|s| !s.is_empty() && !self.shown) {
            self.instruction = Some(s.into());
            self.instruction_at = timestamp;
            self.flush_user_instruction(py)?;
        }
        Ok(())
    }
    fn flush_user_instruction(&mut self, py: Python<'_>) -> PyResult<bool> {
        if self.shown || self.instruction.is_none() {
            return Ok(false);
        }
        for (id, row) in self.agents.bind(py).clone().iter() {
            if get(&row, "parent_id")?.is_none() {
                self.shown = true;
                let content = self.instruction.take().unwrap_or_default();
                let time = self.instruction_at.take();
                self.chat(py, &text(&id)?, "user", &content, "user_instruction", time)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn hydrate_from_run_dir(&mut self, py: Python<'_>, run_dir: &Obj<'_>) -> PyResult<()> {
        let history =
            native(py)?.call_method1("terminal_history", (run_dir, self._history_limit))?;
        for item in history.get_item(0)?.try_iter()? {
            let row = item?;
            let fields = kw!(py,"name"=>row.get_item("name")?,"parent_id"=>row.get_item("parent_id")?,"status"=>row.get_item("status")?,"error_message"=>get(&row,"error_message")?);
            self.update_agent(py, &row.get_item("id")?.extract::<String>()?, &fields)?;
        }
        self.shown |= history.get_item(3)?.is_truthy()?;
        self.flush_user_instruction(py)?;
        self._next_event_id += history.get_item(2)?.extract::<usize>()?;
        for item in history.get_item(1)?.try_iter()? {
            let row = item?;
            let agent = row.get_item("agent_id")?.extract::<String>()?;
            let kind = row.get_item("type")?.extract::<String>()?;
            let data = row.get_item("data")?;
            let event = self.append(
                py,
                &agent,
                &kind,
                &data,
                row.get_item("timestamp")?.extract()?,
            )?;
            event.set_item("version", row.get_item("version")?)?;
            if kind == "tool" {
                self.calls
                    .insert((agent, text(&data.get_item("call_id")?)?), event.unbind());
            }
        }
        Ok(())
    }

    fn record_agent_error(&mut self, py: Python<'_>, agent_id: &str, error: &str) -> PyResult<()> {
        self.chat(
            py,
            agent_id,
            "assistant",
            &format!("An error occurred: {error}\nI'm now waiting for new instructions."),
            "agent_error",
            None,
        )
    }
    fn record_user_message(
        &mut self,
        py: Python<'_>,
        agent_id: &str,
        content: &str,
    ) -> PyResult<()> {
        self.chat(py, agent_id, "user", content, "tui_user", None)
    }
    fn ingest_sdk_event(
        &mut self,
        py: Python<'_>,
        agent_id: &str,
        event: &Obj<'_>,
    ) -> PyResult<()> {
        let kind = attr(event, "type")?;
        if kind.eq("raw_response_event")? {
            let data = attr(event, "data")?;
            if attr(&data, "type")?.eq("response.output_text.delta")? {
                let delta = attr(&data, "delta")?;
                if delta.is_truthy()? {
                    self.assistant(py, agent_id, &text(&delta)?, false)?;
                }
            }
        } else if kind.eq("run_item_stream_event")? {
            let item = attr(event, "item")?;
            match attr(&item, "type")?.extract::<String>().as_deref() {
                Ok("message_output_item") => {
                    self.assistant(py, agent_id, &sdk::message(&item)?, true)?
                }
                Ok("tool_call_item") => self._record_tool_call_data(
                    py,
                    agent_id,
                    sdk::tool(&item, false)?.as_any(),
                    None,
                )?,
                Ok("tool_call_output_item") => self._record_tool_output_data(
                    py,
                    agent_id,
                    sdk::tool(&item, true)?.as_any(),
                    None,
                )?,
                _ => {}
            }
        }
        Ok(())
    }

    fn events_for_agent<'p>(&self, py: Python<'p>, agent_id: &str) -> PyResult<Bound<'p, PyList>> {
        let result = PyList::empty(py);
        for event in self.events.bind(py).iter() {
            if get(&event, "agent_id")?.eq(agent_id)? {
                result.append(event)?;
            }
        }
        Ok(result)
    }
    fn has_events_for_agent(&self, py: Python<'_>, agent_id: &str) -> PyResult<bool> {
        for event in self.events.bind(py).iter() {
            if get(&event, "agent_id")?.eq(agent_id)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[pyo3(signature=(agent_id,event_type,data,*,timestamp=None))]
    fn _append_event<'p>(
        &mut self,
        py: Python<'p>,
        agent_id: &str,
        event_type: &str,
        data: &Obj<'p>,
        timestamp: Option<String>,
    ) -> PyResult<Map<'p>> {
        self.append(py, agent_id, event_type, data, timestamp)
    }
    #[pyo3(signature=(event,*,timestamp=None))]
    fn _bump_event(&mut self, event: &Map<'_>, timestamp: Option<String>) -> PyResult<()> {
        self.bump(event, timestamp)
    }

    #[pyo3(signature=(agent_id,call,*,timestamp=None))]
    fn _record_tool_call_data(
        &mut self,
        py: Python<'_>,
        agent_id: &str,
        call: &Obj<'_>,
        timestamp: Option<String>,
    ) -> PyResult<()> {
        let id = call.get_item("call_id")?;
        let key = (agent_id.to_owned(), text(&id)?);
        let name = call.get_item("tool_name")?;
        let args = call.get_item("args")?;
        let data = kw!(py,"tool_name"=>&name,"args"=>&args,"status"=>"running","agent_id"=>agent_id,"call_id"=>id);
        let info = py
            .import("strix.tools.mcp")?
            .call_method1("resolve_mcp_call", (name, args))?;
        if !info.is_none() {
            data.set_item("mcp_connection", info.getattr("connection")?)?;
            data.set_item("mcp_tool", info.getattr("tool")?)?;
        }
        if let Some(existing) = self.calls.get(&key) {
            let event = existing.bind(py).clone();
            get(&event, "data")?.call_method1("update", (data,))?;
            self.bump(&event, timestamp)?;
        } else {
            let event = self.append(py, agent_id, "tool", &data, timestamp)?;
            self.calls.insert(key, event.unbind());
        }
        Ok(())
    }

    #[pyo3(signature=(agent_id,output,*,timestamp=None))]
    fn _record_tool_output_data(
        &mut self,
        py: Python<'_>,
        agent_id: &str,
        output: &Obj<'_>,
        timestamp: Option<String>,
    ) -> PyResult<()> {
        let id = output.get_item("call_id")?;
        let key = (agent_id.to_owned(), text(&id)?);
        let event = if let Some(existing) = self.calls.get(&key) {
            existing.bind(py).clone()
        } else {
            let data = kw!(py,"tool_name"=>output.get_item("tool_name")?,"args"=>PyDict::new(py),"status"=>"completed","agent_id"=>agent_id,"call_id"=>id);
            let event = self.append(py, agent_id, "tool", &data, timestamp.clone())?;
            self.calls.insert(key, event.clone().unbind());
            event
        };
        let (value, status) = sdk::result(&output.get_item("output")?)?;
        let data = get(&event, "data")?;
        data.set_item("result", value)?;
        data.set_item("status", status)?;
        self.bump(&event, timestamp)
    }
}

#[pymodule(gil_used = true)]
fn live_view(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<View>()?;
    m.add("_RollingView", m.py().get_type::<RollingView>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_reuses_row_and_latest_cursor() -> PyResult<()> {
        Python::attach(|py| {
            let view = py.get_type::<RollingView>().call0()?;
            let ns = py.import("types")?.getattr("SimpleNamespace")?;
            for delta in ["hé", "llo"] {
                let data = ns.call(
                    (),
                    Some(&kw!(py,"type"=>"response.output_text.delta","delta"=>delta)),
                )?;
                let stream =
                    ns.call((), Some(&kw!(py,"type"=>"raw_response_event","data"=>data)))?;
                view.call_method1("ingest_sdk_event", ("agent", stream))?;
            }
            let rows = view.getattr("events")?;
            assert_eq!(rows.len()?, 1);
            let row = rows.get_item(0)?;
            assert!(row.get_item("data")?.get_item("content")?.eq("héllo")?);
            view.call_method1("record_user_message", ("other", "text"))?;
            let item=ns.call((),Some(&kw!(py,"type"=>"message_output_item","raw_item"=>kw!(py,"content"=>["final"," message"]))))?;
            let stream = ns.call(
                (),
                Some(&kw!(py,"type"=>"run_item_stream_event","item"=>item)),
            )?;
            view.call_method1("ingest_sdk_event", ("agent", stream))?;
            let diff = view.call_method1("event_changes_since", (1,))?;
            assert!(diff.get_item(0)?.eq(4)?);
            let changes = diff.get_item(1)?;
            assert_eq!(changes.len()?, 2);
            assert!(changes.get_item(1)?.is(&row));
            assert!(row
                .get_item("data")?
                .get_item("content")?
                .eq("final message")?);
            assert!(view
                .call_method1("event_changes_since", (5,))
                .unwrap_err()
                .is_instance_of::<PyValueError>(py));
            Ok(())
        })
    }

    #[test]
    fn transcript_views_have_distinct_bounds() -> PyResult<()> {
        Python::attach(|py| {
            let base = py.get_type::<View>().call0()?;
            let rolling = py.get_type::<RollingView>().call0()?;
            assert!(rolling.is_instance_of::<View>());
            assert!(base.getattr("_history_limit")?.eq(0)?);
            assert!(rolling.getattr("_history_limit")?.eq(rolling::LIMIT)?);
            for view in [base, rolling] {
                view.call_method1("set_user_instruction", ("  summary  ",))?;
                view.call_method1("upsert_agent", ("root",))?;
                assert!(view.call_method0("flush_user_instruction")?.is_truthy()?);
                assert!(!view.call_method0("flush_user_instruction")?.is_truthy()?);
                let rows = view.call_method1("events_for_agent", ("root",))?;
                assert_eq!(rows.len()?, 1);
                assert!(rows
                    .get_item(0)?
                    .get_item("data")?
                    .get_item("content")?
                    .eq("summary")?);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod history_tests;
