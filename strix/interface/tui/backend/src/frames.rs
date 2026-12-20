//! Stage display updates. The async writer commits only after the last frame succeeds.
use super::*;
use crate::await_sdk::wait;
use display::projection_module;
use pyo3::types::PyTuple;

pub(super) async fn join_cancelled(task: Py<PyAny>) -> PyResult<()> {
    if let Err(err) = wait(task).await {
        let cancelled = Python::attach(|py| -> PyResult<_> {
            Ok(err.is_instance(py, &py.import("asyncio")?.getattr("CancelledError")?))
        })?;
        if !cancelled {
            return Err(err);
        }
    }
    Ok(())
}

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

    async fn _read_loop(slf: Py<Self>) -> PyResult<()> {
        let result = read_updates(&slf).await;
        match result {
            Err(err)
                if Python::attach(|py| {
                    err.is_instance_of::<PyEOFError>(py) || err.is_instance_of::<PyOSError>(py)
                }) =>
            {
                Python::attach(|py| Self::_close_socket(slf.bind(py)))
            }
            other => other,
        }
    }

    async fn _handle_message(slf: Py<Self>, raw: Py<PyBytes>) -> PyResult<Reply> {
        handle_message(&slf, raw).await
    }

    async fn _read_frame(slf: Py<Self>, maximum: usize) -> PyResult<Py<PyBytes>> {
        read_frame(&slf, maximum).await
    }

    /// Publish state only after the client has acknowledged the protocol.
    #[pyo3(signature=(connection,handshake_timeout=None))]
    async fn start(
        slf: Py<Self>,
        connection: Py<PyAny>,
        handshake_timeout: Option<f64>,
    ) -> PyResult<()> {
        let timeout = match handshake_timeout {
            Some(t) => t,
            None => Python::attach(|py| server(py)?.getattr("_HANDSHAKE_TIMEOUT")?.extract())?,
        };
        Self::_handshake(Python::attach(|py| slf.clone_ref(py)), connection, timeout).await?;
        Python::attach(|py| {
            let owner = slf.bind(py);
            owner.setattr("activated", true)?;
            let aio = py.import("asyncio")?;
            for (name, method) in [
                ("_reader_task", "_read_loop"),
                ("_broadcast_task", "_broadcast_loop"),
            ] {
                owner.setattr(
                    name,
                    aio.call_method1("create_task", (owner.call_method0(method)?,))?,
                )?;
            }
            Self::notify_changed(owner)
        })
    }

    async fn close(slf: Py<Self>) -> PyResult<()> {
        let others = Python::attach(|py| -> PyResult<_> {
            let current = py.import("asyncio")?.call_method0("current_task")?;
            let mut others = Vec::new();
            for field in ["_reader_task", "_broadcast_task"] {
                let task = slf.bind(py).getattr(field)?;
                if !task.is_none() {
                    task.call_method0("cancel")?;
                    if !task.is(&current) {
                        others.push(task.unbind());
                    }
                }
            }
            Ok(others)
        })?;
        for task in others {
            join_cancelled(task).await?;
        }
        Python::attach(|py| {
            let owner = slf.bind(py);
            owner.setattr("_reader_task", py.None())?;
            owner.setattr("_broadcast_task", py.None())?;
            Self::_close_socket(owner)
        })
    }

    async fn _handshake(slf: Py<Self>, connection: Py<PyAny>, timeout: f64) -> PyResult<()> {
        Python::attach(|py| -> PyResult<()> {
            let server = slf.bind(py);
            if !server.getattr("_socket")?.is_none() {
                return Err(pyo3::exceptions::PyRuntimeError::new_err(
                    "TUI backend is already started",
                ));
            }
            connection.call_method1(py, "setblocking", (false,))?;
            server.setattr("_socket", connection)
        })?;
        if let Err(err) = negotiate(&slf, timeout).await {
            return Python::attach(|py| {
                use pyo3::exceptions::{PyTimeoutError, PyTypeError};
                let message = if err.is_instance_of::<PyTimeoutError>(py) {
                    "Timed out waiting for TUI protocol ready".to_owned()
                } else if err.is_instance_of::<PyEOFError>(py)
                    || err.is_instance_of::<PyOSError>(py)
                {
                    format!("TUI closed during protocol handshake: {}", err.value(py))
                } else if err.is_instance_of::<PyTypeError>(py)
                    || err.is_instance_of::<PyValueError>(py)
                {
                    err.value(py).str()?.to_string()
                } else {
                    return Err(err);
                };
                let failure = protocol::ProtocolHandshakeError::new_err(message);
                failure.set_cause(py, Some(err));
                Err(failure)
            });
        }
        Ok(())
    }

    async fn _send_command_response(slf: Py<Self>, response: Py<PyAny>) -> PyResult<()> {
        let op = Python::attach(|py| slf.call_method1(py, "_send", (&response,)))?;
        if let Err(err) = wait(op).await {
            let fallback = Python::attach(|py| -> PyResult<_> {
                if !err.is_instance(py, &server(py)?.getattr("_MessageTooLargeError")?) {
                    return Err(err);
                }
                let short = slf.call_method1(py, "_oversized_response", (response,))?;
                slf.call_method1(py, "_send", (short,))
            })?;
            wait(fallback).await?;
        }
        Ok(())
    }

    /// Coalesce bursts for 50 ms without dropping changes signaled while
    /// the client is receiving the current snapshot.
    async fn _broadcast_loop(slf: Py<Self>) -> PyResult<()> {
        let result = async {
            let event = Python::attach(|py| slf.getattr(py, "_broadcast_event"))?;
            loop {
                wait(Python::attach(|py| event.call_method0(py, "wait"))?).await?;
                let delay = Python::attach(|py| {
                    event.call_method0(py, "clear")?;
                    py.import("asyncio")?
                        .call_method1("sleep", (0.05,))
                        .map(Bound::unbind)
                })?;
                wait(delay).await?;
                wait(Python::attach(|py| slf.call_method0(py, "_flush_updates"))?).await?;
            }
        }
        .await;
        Python::attach(|py| {
            let error: PyErr = match result {
                Ok(()) => return Ok(()),
                Err(err) => err,
            };
            if error.is_instance_of::<PyValueError>(py) {
                server(py)?.getattr("logger")?.call_method(
                    "exception",
                    ("TUI projection could not be framed",),
                    Some(&kw!(py,"exc_info"=>error.value(py))),
                )?;
            } else if !error.is_instance_of::<PyOSError>(py) {
                return Err(error);
            }
            Self::_close_socket(slf.bind(py))
        })
    }

    async fn _send(slf: Py<Self>, message: Py<PyAny>) -> PyResult<()> {
        let op = Python::attach(|py| {
            let raw = slf.call_method1(py, "_encode", (message,))?;
            slf.call_method1(py, "_send_raw", (raw,))
        })?;
        wait(op).await?;
        Ok(())
    }

    async fn _send_raw(slf: Py<Self>, raw: Py<PyBytes>) -> PyResult<()> {
        let (connection, frame, lock) = Python::attach(|py| -> PyResult<_> {
            let connection = slf.call_method0(py, "_connected_socket")?;
            let frame = server(py)?.call_method1("frame", (raw,))?.unbind();
            Ok((connection, frame, slf.getattr(py, "_write_lock")?))
        })?;
        let _guard = crate::async_lock::acquire(lock).await?;
        let send = Python::attach(|py| {
            py.import("asyncio")?
                .call_method0("get_running_loop")?
                .call_method1("sock_sendall", (connection, frame))
                .map(Bound::unbind)
        })?;
        wait(send).await?;
        Ok(())
    }

    async fn _flush_updates(slf: Py<Self>) -> PyResult<()> {
        let lock = Python::attach(|py| slf.getattr(py, "_sync_lock"))?;
        let _guard = crate::async_lock::acquire(lock).await?;
        wait(Python::attach(|py| {
            slf.call_method0(py, "_send_state_if_changed")
        })?)
        .await?;
        let names = Python::attach(|py| {
            server(py)?
                .getattr("_COLLECTIONS")?
                .extract::<Vec<String>>()
        })?;
        for name in names {
            wait(Python::attach(|py| {
                slf.call_method1(py, "_send_collection_if_changed", (name,))
            })?)
            .await?;
        }
        Ok(())
    }

    async fn _resync_collection(slf: Py<Self>, name: String) -> PyResult<()> {
        let lock = Python::attach(|py| slf.getattr(py, "_sync_lock"))?;
        let _guard = crate::async_lock::acquire(lock).await?;
        let op = Python::attach(|py| {
            slf.bind(py)
                .call_method(
                    "_send_collection_if_changed",
                    (name,),
                    Some(&kw!(py,"resync"=>true)),
                )
                .map(Bound::unbind)
        })?;
        wait(op).await?;
        Ok(())
    }

    async fn _send_state_if_changed(slf: Py<Self>) -> PyResult<()> {
        let update = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let Some((rev, fingerprint, raw)) = Self::_state_update(owner)? else {
                return Ok(None);
            };
            let op = owner.call_method1("_send_raw", (raw,))?;
            Ok(Some((rev, fingerprint.unbind(), op.unbind())))
        })?;
        if let Some((rev, fingerprint, op)) = update {
            wait(op).await?;
            Python::attach(|py| -> PyResult<()> {
                let owner = slf.bind(py);
                owner.setattr("_state_revision", rev)?;
                owner.setattr("_state_fingerprint", fingerprint)
            })?;
        }
        Ok(())
    }

    #[pyo3(signature=(name,*,resync=false))]
    async fn _send_collection_if_changed(
        slf: Py<Self>,
        name: String,
        resync: bool,
    ) -> PyResult<()> {
        let update = Python::attach(|py| -> PyResult<_> {
            let Some((revision, index, cursor, frames)) =
                Self::_collection_update(slf.bind(py), &name, resync)?
            else {
                return Ok(None);
            };
            Ok(Some((
                revision,
                index.unbind(),
                cursor.unbind(),
                frames.try_iter()?.unbind(),
            )))
        })?;
        let Some((revision, index, cursor, frames)) = update else {
            return Ok(());
        };
        // Pull one frame at a time. Keep the prior cursor and index if the
        // client disconnects or the sender is cancelled during the batch.
        while let Some(op) = Python::attach(|py| -> PyResult<_> {
            let mut it = frames.bind(py).clone();
            it.next()
                .map(|raw| slf.call_method1(py, "_collection_frame", (raw?,)))
                .transpose()
        })? {
            wait(op).await?;
        }
        Python::attach(|py| {
            let state = slf.bind(py).getattr("_collections")?.get_item(name)?;
            state.setattr("revision", revision)?;
            state.setattr("index", index)?;
            state.setattr("source_cursor", cursor)
        })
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

type Reply = (Option<Py<PyDict>>, Option<String>);

async fn read_updates(owner: &Py<DisplayFrames>) -> PyResult<()> {
    loop {
        let op = Python::attach(|py| {
            owner.call_method1(
                py,
                "_read_frame",
                (server(py)?.getattr("MAX_COMMAND_BYTES")?,),
            )
        })?;
        let raw = wait(op).await?;
        let reply = wait(Python::attach(|py| {
            owner.call_method1(py, "_handle_message", (raw,))
        })?)
        .await?;
        let (response, resync) = Python::attach(|py| reply.extract::<Reply>(py))?;
        if let Some(response) = response {
            wait(Python::attach(|py| {
                owner.call_method1(py, "_send_command_response", (response,))
            })?)
            .await?;
        }
        if let Some(name) = resync {
            wait(Python::attach(|py| {
                owner.call_method1(py, "_resync_collection", (name,))
            })?)
            .await?;
        }
    }
}

enum Incoming {
    Resync(Reply),
    Pending(Py<PyAny>),
}

// Correlate errors even when decoding fails before an ID becomes available.
// No frame state is borrowed while the application callback runs.
async fn handle_message(owner: &Py<DisplayFrames>, raw: Py<PyBytes>) -> PyResult<Reply> {
    let mut request = None;
    let mut command = String::new();
    let outcome = async {
        let incoming = Python::attach(|py| -> PyResult<Incoming> {
            let server = owner.bind(py);
            let (id, name, payload) = server
                .call_method1("_decode_message", (&raw,))?
                .extract::<(String, String, Py<PyAny>)>()?;
            request = Some(id.clone());
            command = name;
            server.call_method1("_remember_request", (&id,))?;
            if command == "collection.resync" {
                return Ok(Incoming::Resync(
                    server
                        .call_method1("_resync_response", (id, payload))?
                        .extract()?,
                ));
            }
            Ok(Incoming::Pending(
                server
                    .getattr("controller")?
                    .call_method1("handle", (&command, payload))?
                    .unbind(),
            ))
        })?;
        let op = match incoming {
            Incoming::Resync(reply) => return Ok(reply),
            Incoming::Pending(op) => op,
        };
        let result = wait(op).await?;
        Python::attach(|py| -> PyResult<Reply> {
            let message = owner
                .bind(py)
                .call_method1("_command_result", (&request, &command, result))?;
            Ok((Some(message.cast_into::<PyDict>()?.unbind()), None))
        })
    }
    .await;
    match outcome {
        Err(err) => Python::attach(|py| {
            if !err.is_instance_of::<PyException>(py) {
                return Err(err);
            }
            let failure = owner
                .bind(py)
                .call_method1("_command_failure", (raw, request, command, err.value(py)))?;
            Ok((failure.extract()?, None))
        }),
        reply => reply,
    }
}

async fn read_exactly(owner: &Py<DisplayFrames>, size: usize) -> PyResult<Vec<u8>> {
    let (connection, event_loop) = Python::attach(|py| -> PyResult<_> {
        Ok((
            DisplayFrames::_connected_socket(owner.bind(py))?.unbind(),
            py.import("asyncio")?
                .call_method0("get_running_loop")?
                .unbind(),
        ))
    })?;
    let mut data = Vec::with_capacity(size);
    while data.len() < size {
        let receive = Python::attach(|py| {
            event_loop.call_method1(py, "sock_recv", (&connection, size - data.len()))
        })?;
        let chunk = wait(receive).await?;
        Python::attach(|py| -> PyResult<()> {
            let bytes = chunk.bind(py).cast::<PyBytes>()?.as_bytes();
            if bytes.is_empty() {
                return Err(PyEOFError::new_err("TUI IPC peer closed"));
            }
            data.extend_from_slice(bytes);
            Ok(())
        })?;
    }
    Ok(data)
}

async fn read_frame(owner: &Py<DisplayFrames>, maximum: usize) -> PyResult<Py<PyBytes>> {
    let header = read_exactly(owner, 4).await?;
    let size = protocol::frame_size(&header, maximum)?;
    let data = read_exactly(owner, size).await?;
    Ok(Python::attach(|py| PyBytes::new(py, &data).unbind()))
}

async fn negotiate(owner: &Py<DisplayFrames>, timeout: f64) -> PyResult<()> {
    let hello = Python::attach(|py| -> PyResult<_> {
        let fields = kw!(py,"capabilities"=>PyList::new(py,protocol::CAPABILITIES)?);
        owner.call_method1(
            py,
            "_send",
            (protocol::envelope(py, "hello", &fields, None)?,),
        )
    })?;
    wait(hello).await?;
    let op = Python::attach(|py| -> PyResult<_> {
        let limit = server(py)?.getattr("MAX_COMMAND_BYTES")?;
        let read = owner.call_method1(py, "_read_frame", (limit,))?;
        Ok(py
            .import("asyncio")?
            .call_method1("wait_for", (read, timeout))?
            .unbind())
    })?;
    let raw = wait(op).await?;
    Python::attach(|py| protocol::validate_ready(raw.bind(py).cast()?))
}
