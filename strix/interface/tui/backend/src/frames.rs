//! Stage display updates. The async writer commits only after the last frame succeeds.
use super::*;
use display::projection_module;
use pyo3::types::PyTuple;

fn server(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.tui.backend.server")
}
fn oversized(py: Python<'_>, message: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        server(py)?
            .getattr("_MessageTooLargeError")?
            .call1((message,))?,
    ))
}

#[pyclass(
    name = "_DisplayFrames",
    module = "strix.interface.tui.backend",
    subclass
)]
#[derive(Default)]
pub(super) struct DisplayFrames {
    seen: std::collections::HashSet<String>,
    order: std::collections::VecDeque<String>,
}
type StateUpdate<'p> = (u64, Obj<'p>, Obj<'p>);
type CollectionUpdate<'p> = (u64, Obj<'p>, Obj<'p>, Obj<'p>);

#[pyclass(get_all, set_all, module = "strix.interface.tui.backend")]
#[derive(Default)]
struct CollectionState {
    revision: u64,
    index: Option<Py<PyBytes>>,
    source_cursor: Option<Py<PyAny>>,
}

#[pymethods]
impl DisplayFrames {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Map<'_>>) -> Self {
        Self::default()
    }

    fn _init_frames(slf: &Bound<'_, Self>, controller: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let aio = py.import("asyncio")?;
        slf.setattr("controller", controller)?;
        for name in [
            "_socket",
            "_reader_task",
            "_broadcast_task",
            "_state_fingerprint",
        ] {
            slf.setattr(name, py.None())?;
        }
        slf.setattr("_broadcast_event", aio.call_method0("Event")?)?;
        for name in ["_write_lock", "_sync_lock"] {
            slf.setattr(name, aio.call_method0("Lock")?)?;
        }
        slf.setattr("_state_revision", 0)?;
        let collections = PyDict::new(py);
        for name in server(py)?.getattr("_COLLECTIONS")?.try_iter()? {
            collections.set_item(name?, Bound::new(py, CollectionState::default())?)?;
        }
        slf.setattr("_collections", collections)?;
        slf.setattr("activated", false)?;
        controller.call_method1("set_change_callback", (slf.getattr("notify_changed")?,))?;
        Ok(())
    }

    fn _resync_response<'p>(
        slf: &Bound<'p, Self>,
        request_id: &str,
        payload: &Obj<'p>,
    ) -> PyResult<(Map<'p>, Obj<'p>)> {
        let py = slf.py();
        let name = get(payload, "collection")?;
        let choices = server(py)?.getattr("_COLLECTIONS")?;
        if !name.is_instance_of::<PyString>() || !choices.contains(&name)? {
            let labels = PyString::new(py, ", ").call_method1("join", (choices,))?;
            return Err(PyValueError::new_err(format!(
                "collection must be one of: {labels}"
            )));
        }
        let result = kw!(py,"collection"=>&name,"resyncing"=>true);
        let response = Self::_command_result(
            slf,
            request_id,
            &PyString::new(py, "collection.resync"),
            &result,
        )?;
        Ok((response, name))
    }

    fn _command_result<'p>(
        slf: &Bound<'p, Self>,
        request_id: &str,
        command: &Obj<'p>,
        result: &Obj<'p>,
    ) -> PyResult<Map<'p>> {
        let py = slf.py();
        let body = kw!(py,"ok"=>true,"command"=>command,"result"=>result);
        protocol::envelope(py, "command_result", &body, Some(request_id))
    }

    #[pyo3(signature=(raw,request_id,command,exc))]
    fn _command_failure<'p>(
        slf: &Bound<'p, Self>,
        raw: &Bound<'p, PyBytes>,
        request_id: Option<Obj<'p>>,
        command: Obj<'p>,
        exc: &Obj<'p>,
    ) -> PyResult<Option<Map<'p>>> {
        let py = slf.py();
        let (id, label) = if request_id.is_some() {
            (request_id, command)
        } else {
            protocol::error_identity(raw)?
        };
        let Some(id) = id else {
            server(py)?
                .getattr("logger")?
                .call_method1("warning", ("Ignoring uncorrelatable TUI command: %s", exc))?;
            return Ok(None);
        };
        let body = kw!(py,"ok"=>false,"command"=>label,"error"=>protocol::structured_error(exc)?);
        protocol::envelope(py, "command_result", &body, Some(id.extract()?)).map(Some)
    }

    fn _close_socket(slf: &Bound<'_, Self>) -> PyResult<()> {
        let socket = slf.getattr("_socket")?;
        if !socket.is_none() {
            socket.call_method0("close")?;
            slf.setattr("_socket", slf.py().None())?;
        }
        Ok(())
    }

    fn notify_changed(slf: &Bound<'_, Self>) -> PyResult<()> {
        if slf.getattr("activated")?.is_truthy()? {
            slf.getattr("_broadcast_event")?.call_method0("set")?;
        }
        Ok(())
    }

    fn _remember_request(&mut self, request_id: String) -> PyResult<()> {
        if !self.seen.insert(request_id.clone()) {
            return Err(PyValueError::new_err(format!(
                "duplicate request_id: {request_id}"
            )));
        }
        self.order.push_back(request_id);
        if self.order.len() > 10_000 {
            if let Some(first) = self.order.pop_front() {
                self.seen.remove(&first);
            }
        }
        Ok(())
    }

    fn _connected_socket<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        let socket = slf.getattr("_socket")?;
        if socket.is_none() {
            return Err(pyo3::exceptions::PyConnectionError::new_err(
                "TUI IPC connection is closed",
            ));
        }
        Ok(socket)
    }

    fn _collection_frame<'p>(slf: &Bound<'p, Self>, raw: &Bound<'p, PyBytes>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let limit = server(py)?
            .getattr("MAX_COLLECTION_FRAME_BYTES")?
            .extract::<usize>()?;
        if raw.as_bytes().is_empty() || raw.as_bytes().len() > limit {
            return Err(oversized(py, "Invalid terminal collection frame size")?);
        }
        slf.call_method1("_send_raw", (raw,))
    }

    fn _encode<'p>(slf: &Bound<'p, Self>, message: &Obj<'p>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let raw = projection::wire_bytes(&projection_module(py)?, message)?;
        let max: usize = server(py)?.getattr("MAX_COMMAND_BYTES")?.extract()?;
        if raw.len()? > max {
            return Err(oversized(
                py,
                &format!("TUI IPC message exceeds {max} bytes"),
            )?);
        }
        Ok(raw.into_any())
    }

    fn _oversized_response<'p>(slf: &Bound<'p, Self>, response: &Obj<'p>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let request = get(response, "request_id")?;
        let payload = get(response, "payload")?;
        let command = if payload.is_instance_of::<PyDict>() {
            payload.call_method1("get", ("command", ""))?
        } else {
            PyString::new(py, "").into_any()
        };
        let error = kw!(py,"code"=>"result_too_large","message"=>"Command result exceeds the terminal frame limit","retryable"=>false);
        let body = kw!(py,"ok"=>false,"command"=>command,"error"=>error);
        let kwargs = kw!(py,"request_id"=>request.is_instance_of::<PyString>().then_some(request));
        server(py)?.call_method("envelope", ("command_result", body), Some(&kwargs))
    }

    fn _state_update<'p>(slf: &Bound<'p, Self>) -> PyResult<Option<StateUpdate<'p>>> {
        let py = slf.py();
        let revision = slf.getattr("_state_revision")?.extract::<u64>()? + 1;
        let old = slf.getattr("_state_fingerprint")?;
        let pair = slf
            .getattr("controller")?
            .call_method1("state_frame", (revision, &old))?;
        let fingerprint = pair.get_item(0)?;
        if fingerprint.eq(old)? {
            return Ok(None);
        }
        let raw = pair.get_item(1)?;
        if !raw.is_truthy()?
            || raw.len()?
                > server(py)?
                    .getattr("MAX_COMMAND_BYTES")?
                    .extract::<usize>()?
        {
            return Err(oversized(py, "Invalid terminal state frame size")?);
        }
        Ok(Some((revision, fingerprint, raw)))
    }

    fn _collection_update<'p>(
        slf: &Bound<'p, Self>,
        name: &str,
        resync: bool,
    ) -> PyResult<Option<CollectionUpdate<'p>>> {
        let py = slf.py();
        let m = projection_module(py)?;
        let controller = slf.getattr("controller")?;
        let state = slf.getattr("_collections")?.get_item(name)?;
        let revision = state.getattr("revision")?.extract::<u64>()?;
        let previous = if resync {
            py.None().into_bound(py)
        } else {
            state.getattr("index")?
        };
        let source = state.getattr("source_cursor")?;
        let (cursor, rows) = if !previous.is_none() && !source.is_none() {
            let pair = controller.call_method1("event_changes", (&source,))?;
            let cursor = pair.get_item(0)?;
            if cursor.eq(source)? {
                return Ok(None);
            }
            let events = pair.get_item(1)?;
            if events.len()? == 1 {
                let (index, frames) =
                    projection::single_event(&m, previous.cast()?, &events.get_item(0)?, revision)?;
                return Ok(Some((
                    revision + u64::from(!frames.is_empty()),
                    index.into_any(),
                    cursor,
                    frames.into_any(),
                )));
            }
            (
                cursor,
                projection::project_items(&m, events.cast()?)?.into_any(),
            )
        } else if name == "events" {
            let pair = controller.call_method1("collection_snapshot", (name,))?;
            (pair.get_item(0)?, pair.get_item(1)?)
        } else {
            (
                py.None().into_bound(py),
                controller.call_method1("snapshot_source", (name,))?,
            )
        };
        let previous = if previous.is_none() {
            None
        } else {
            Some(previous.cast()?)
        };
        let (index, bootstrap, values) =
            projection::collection_diff(&m, name, rows.cast()?, previous)?;
        let index = index.into_any();
        if bootstrap || !values.is_empty() {
            let base = (!bootstrap).then_some(revision);
            let frames =
                projection::collection_frames(&m, name.to_owned(), revision + 1, &values, base);
            Ok(Some((
                revision + 1,
                index,
                cursor,
                Bound::new(py, frames)?.into_any(),
            )))
        } else {
            Ok(Some((
                revision,
                index,
                cursor,
                PyTuple::empty(py).into_any(),
            )))
        }
    }
}

#[test]
fn request_window_evicts_only_the_oldest_entry() {
    Python::attach(|_| {
        let mut state = DisplayFrames::default();
        for id in 0..10_001 {
            state._remember_request(id.to_string()).unwrap();
        }
        assert!(state._remember_request("1".into()).is_err());
        assert!(state._remember_request("0".into()).is_ok());
        assert_eq!(state.seen.len(), 10_000);
    });
}
