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
pub(super) struct DisplayFrames;
type StateUpdate<'p> = (u64, Obj<'p>, Obj<'p>);
type CollectionUpdate<'p> = (u64, Obj<'p>, Obj<'p>, Obj<'p>);

#[pymethods]
impl DisplayFrames {
    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Map<'_>>) -> Self {
        Self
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
