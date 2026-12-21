//! Only explicitly selected display fields may cross the projection boundary.
use super::events::{Event, Object, UiCall};
use super::*;
use pyo3::exceptions::PyRuntimeError;
use pyo3::types::{PySet, PySlice, PyTuple};

pub(super) fn projection_module(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.tui.backend.projection")
}
fn head<'p>(items: &Obj<'p>, n: isize) -> PyResult<Obj<'p>> {
    items.get_item(PySlice::new(items.py(), 0, n, 1))
}
fn tail<'p>(items: &Obj<'p>, n: isize) -> PyResult<Obj<'p>> {
    items.get_item(PySlice::new(items.py(), -n, isize::MAX, 1))
}
pub(super) fn usage<'p>(report: &Obj<'p>) -> PyResult<Map<'p>> {
    let result = PyDict::new(report.py());
    if !report.is_none() {
        result.call_method1("update", (report.call_method0("get_total_llm_usage")?,))?;
    }
    Ok(result)
}
fn optional<T: Default>(py: Python<'_>, result: PyResult<T>) -> PyResult<T> {
    match result {
        Err(e) if e.is_instance_of::<PyException>(py) => Ok(T::default()),
        other => other,
    }
}
fn model_name(module: &Module<'_>) -> PyResult<String> {
    let model = module
        .call_method0("load_settings")?
        .getattr("llm")?
        .getattr("model")?;
    if model.is_truthy()? {
        model.call_method0("strip")?.extract()
    } else {
        Ok(String::new())
    }
}
fn messages<'p>(items: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = items.py();
    let rows = PyList::empty(py);
    for item in tail(items, 10)?.try_iter()? {
        let m = item?;
        rows.append(kw!(py,
            "id"=>m.call_method1("get",("id",""))?.str()?,
            "text"=>m.call_method1("get",("text",""))?,
            "level"=>m.call_method1("get",("level","info"))?.str()?
        ))?;
    }
    Ok(rows)
}
fn connections<'p>(items: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = items.py();
    let rows = PyList::empty(py);
    for entry in head(items, 32)?.try_iter()? {
        let e = entry?;
        rows.append(kw!(py,"name"=>e.get_item("name")?,"tool_count"=>e.get_item("tool_count")?,"dead"=>e.get_item("dead")?))?;
    }
    Ok(rows)
}
fn agent_rows<'p>(owner: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = owner.py();
    let pending = PySet::empty(py)?;
    for entry in owner.call_method0("_pending_approvals")?.try_iter()? {
        pending.add(entry?.get_item("agent_id")?)?;
    }
    let rows = PyList::empty(py);
    let agents = owner.getattr("live_view")?.getattr("agents")?;
    for item in agents.call_method0("values")?.try_iter()? {
        let item = item?;
        let row = PyDict::new(py);
        for k in [
            "id",
            "name",
            "model",
            "effort_fraction",
            "parent_id",
            "status",
            "error_message",
            "created_at",
            "updated_at",
        ] {
            if item.contains(k)? {
                row.set_item(k, item.get_item(k)?)?;
            }
        }
        row.set_item("approval_pending", pending.contains(get(&item, "id")?)?)?;
        rows.append(row)?;
    }
    Ok(rows.into_any())
}

#[pyclass(
    name = "_DisplayState",
    module = "strix.interface.tui.backend",
    subclass
)]
pub(super) struct DisplayState;

// Put callback references on a regular subclass so cyclic GC can see
// controller -> bound callback -> runtime -> controller.
pub(super) fn register_controller(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let base = py.get_type::<DisplayState>();
    let init = py
        .import("functools")?
        .call_method1("partialmethod", (wrap_pyfunction!(init_controller, m)?,))?;
    let attrs = kw!(py,"__module__"=>m.name()?,"__init__"=>init);
    let name = "_ControllerState";
    m.add(name, base.get_type().call1((name, (&base,), attrs))?)
}

#[pyfunction(signature=(owner,args,*,live_view=None,coordinator=None,report_state=None,on_start=None,on_verify=None,on_quit=None,on_change=None))]
#[allow(clippy::too_many_arguments)]
fn init_controller(
    owner: &Bound<'_, DisplayState>,
    args: &Obj<'_>,
    live_view: Option<&Obj<'_>>,
    coordinator: Option<&Obj<'_>>,
    report_state: Option<&Obj<'_>>,
    on_start: Option<&Obj<'_>>,
    on_verify: Option<&Obj<'_>>,
    on_quit: Option<&Obj<'_>>,
    on_change: Option<&Obj<'_>>,
) -> PyResult<()> {
    owner.setattr("args", args)?;
    match live_view {
        Some(view) if view.is_truthy()? => owner.setattr("live_view", view)?,
        _ => owner.setattr(
            "live_view",
            owner
                .py()
                .import("strix.interface.tui.backend.controller")?
                .call_method0("TuiLiveView")?,
        )?,
    }
    owner.setattr("coordinator", coordinator)?;
    owner.setattr("report_state", report_state)?;
    owner.call_method1("_init_display", (args,))?;
    owner.setattr("_on_start", on_start)?;
    owner.setattr("_on_verify", on_verify)?;
    owner.setattr("_on_quit", on_quit)?;
    owner.setattr("_on_change", on_change)
}

fn consent_flag(flag: &Obj<'_>, key: &str) -> PyResult<bool> {
    if !flag.is_instance_of::<pyo3::types::PyBool>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(format!(
            "{key} must be a boolean"
        )));
    }
    flag.is_truthy()
}

fn client_loop<'p>(owner: &Bound<'p, DisplayState>) -> PyResult<Option<Obj<'p>>> {
    let target = owner.getattr("scan_loop")?;
    if target.is_none() || target.call_method0("is_closed")?.is_truthy()? {
        return Ok(None);
    }
    Ok(Some(target))
}

fn resolve_review(
    owner: &Bound<'_, DisplayState>,
    id: &Obj<'_>,
    approved: &Obj<'_>,
) -> PyResult<()> {
    let guard = attr(&owner.getattr("coordinator")?, "action_approvals")?;
    let options = kw!(owner.py(),"decided_by"=>"terminal");
    if !guard.is_truthy()?
        || !guard
            .call_method("resolve", (id, approved), Some(&options))?
            .is_truthy()?
    {
        return Err(PyValueError::new_err("Approval is unknown or has expired"));
    }
    Ok(())
}

fn viewer_result<'p>(target: &Obj<'p>, op: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = target.py();
    py.import("asyncio")?
        .call_method1("run_coroutine_threadsafe", (op, target))?
        .call_method("result", (), Some(&kw!(py,"timeout"=>5)))
}

#[pymethods]
impl DisplayState {
    fn handle(slf: Py<Self>, command: String, payload: Object) -> UiCall {
        UiCall::new(slf, Event::Handle(command), Some(payload))
    }
    fn _verify_model(slf: Py<Self>) -> UiCall {
        UiCall::new(slf, Event::Callback { verification: true }, None)
    }
    fn _begin_scan(slf: Py<Self>) -> UiCall {
        UiCall::new(
            slf,
            Event::Callback {
                verification: false,
            },
            None,
        )
    }
    fn _start(slf: Py<Self>, payload: Object) -> UiCall {
        UiCall::new(slf, Event::Start, Some(payload))
    }
    fn _confirm_mount(slf: Py<Self>, payload: Object) -> UiCall {
        UiCall::new(slf, Event::Confirm, Some(payload))
    }

    async fn _send_message(slf: Py<Self>, payload: Object) -> PyResult<Object> {
        let (id, operation) = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let id = owner.call_method1("_required_string", (payload.bind(py), "agent_id"))?;
            let text = owner.call_method1("_required_string", (payload.bind(py), "message"))?;
            let coordinator = owner.getattr("coordinator")?;
            if coordinator.is_none() {
                return Err(PyRuntimeError::new_err("Agent coordinator is unavailable"));
            }
            let target = owner.getattr("scan_loop")?;
            if target.is_none() || target.call_method0("is_closed")?.is_truthy()? {
                return Err(PyRuntimeError::new_err("Scan loop is not ready"));
            }
            owner
                .getattr("live_view")?
                .call_method1("record_user_message", (&id, &text))?;
            let aio = py.import("asyncio")?;
            let task = messages::submit(&coordinator, &id, &text)?;
            let op = if target.is(aio.call_method0("get_running_loop")?) {
                task
            } else {
                let future = aio.call_method1("run_coroutine_threadsafe", (task, target))?;
                aio.call_method1("wrap_future", (future,))?
            };
            Ok((id.unbind(), op.unbind()))
        })?;
        let delivered = await_sdk::wait(operation).await?;
        Python::attach(|py| {
            if !delivered.bind(py).is_truthy()? {
                return Err(PyRuntimeError::new_err("Message could not be delivered"));
            }
            let attrs = kw!(py,"status"=>"waiting","error_message"=>py.None());
            slf.bind(py)
                .getattr("live_view")?
                .call_method("upsert_agent", (id,), Some(&attrs))?;
            Ok(kw!(py,"sent"=>true).into_any().unbind())
        })
    }

    fn _viewer_message(
        slf: &Bound<'_, Self>,
        agent_id: &Obj<'_>,
        message: &Obj<'_>,
    ) -> PyResult<bool> {
        let py = slf.py();
        let opts = kw!(py,"coordinator"=>slf.getattr("coordinator")?,"loop"=>slf.getattr("scan_loop")?,
            "live_view"=>slf.getattr("live_view")?,"target_agent_id"=>agent_id,"message"=>message,
            "notify_changed"=>slf.getattr("notify_changed")?,"wait_for_delivery"=>true);
        py.import("strix.interface.tui.backend.messages")?
            .call_method("send_user_message_to_agent", (), Some(&opts))?
            .extract()
    }

    async fn _open_viewer(slf: Py<Self>, _payload: Object) -> PyResult<Object> {
        Python::attach(|py| {
            slf.call_method1(py, "_show_report", (slf.getattr(py, "_viewer_message")?,))
        })
    }
    #[pyo3(signature=(*,verification=false))]
    fn _setup_activity(slf: Py<Self>, verification: bool) -> SetupActivity {
        SetupActivity {
            owner: slf,
            verification,
        }
    }

    async fn _add_target(slf: Py<Self>, payload: Py<PyDict>) -> PyResult<Py<PyDict>> {
        Python::attach(|py| {
            let owner = slf.bind(py);
            Self::_require_setup_mutable(owner)?;
            let target = Self::_required_string(payload.bind(py), "target")?;
            let targets = owner.getattr("targets")?;
            if !targets.contains(&target)? {
                targets.call_method1("append", (&target,))?;
            }
            Ok(kw!(py,"target"=>target,"total"=>targets.len()?).unbind())
        })
    }

    async fn _set_instruction(slf: Py<Self>, payload: Py<PyDict>) -> PyResult<Py<PyDict>> {
        Python::attach(|py| {
            let owner = slf.bind(py);
            Self::_require_setup_mutable(owner)?;
            let field = payload.bind(py).call_method1("get", ("instruction", ""))?;
            if !field.is_instance_of::<PyString>() {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "instruction must be a string",
                ));
            }
            let value = field.call_method0("strip")?;
            owner.setattr("instruction", &value)?;
            Ok(kw!(py,"instruction"=>value).unbind())
        })
    }

    fn _validate_setup(slf: &Bound<'_, Self>, payload: &Map<'_>) -> PyResult<()> {
        if slf.getattr("scan_started")?.is_truthy()?
            || slf.getattr("_start_in_progress")?.is_truthy()?
        {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Scan is already starting or running",
            ));
        }
        let mount = Self::_mount_requested(payload)?;
        let module = slf.py().import("strix.interface.tui.backend.controller")?;
        if model_name(&module)?.is_empty() {
            return Err(PyValueError::new_err(
                "No model configured. Set STRIX_LLM first.",
            ));
        }
        if slf.getattr("_on_start")?.is_none() {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Scan start is unavailable",
            ));
        }
        if !slf.getattr("targets")?.is_truthy()? && !mount {
            return Err(PyValueError::new_err("No target set. Add a target first."));
        }
        Ok(())
    }

    async fn _quit(slf: Py<Self>, _payload: Py<PyAny>) -> PyResult<Py<PyDict>> {
        let op = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            owner.call_method0("close_viewer")?;
            let cb = owner.getattr("_on_quit")?;
            if cb.is_none() {
                return Ok(None);
            }
            Ok(Some(cb.call0()?.unbind()))
        })?;
        if let Some(op) = op {
            await_sdk::wait(op).await?;
        }
        Python::attach(|py| {
            slf.setattr(py, "scan_state", "stopped")?;
            Ok(kw!(py,"quitting"=>true).unbind())
        })
    }

    /// Report success only when the owning loop accepts the operator's stop.
    async fn _stop_agent(slf: Py<Self>, payload: Py<PyAny>) -> PyResult<Py<PyDict>> {
        use pyo3::exceptions::PyRuntimeError;
        let (id, op) = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let id = Self::_required_string(payload.bind(py), "agent_id")?.extract::<String>()?;
            let row = get(&owner.getattr("live_view")?.getattr("agents")?, &id)?;
            if row.is_none() {
                return Err(PyValueError::new_err(format!("Unknown agent: {id}")));
            }
            let status = row.call_method1("get", ("status", ""))?.str()?.to_string();
            if !matches!(status.as_str(), "running" | "waiting" | "budget_paused") {
                let label = if status.is_empty() {
                    "unknown"
                } else {
                    &status
                };
                return Err(PyRuntimeError::new_err(format!(
                    "Agent '{id}' cannot be stopped while {label}"
                )));
            }
            let coordinator = owner.getattr("coordinator")?;
            let target = client_loop(owner)?
                .filter(|_| !coordinator.is_none())
                .ok_or_else(|| PyRuntimeError::new_err("Scan loop is not ready"))?;
            let aio = py.import("asyncio")?;
            let local = target.is(&aio.call_method0("get_running_loop")?);
            let op = coordinator.call_method1("cancel_descendants_graceful", (&id,))?;
            let op = if local {
                op
            } else {
                let future = aio.call_method1("run_coroutine_threadsafe", (op, target))?;
                aio.call_method1("wrap_future", (future,))?
            };
            Ok((id, op.unbind()))
        })?;
        let accepted = await_sdk::wait(op).await?;
        Python::attach(|py| {
            if !accepted.bind(py).is_truthy()? {
                return Err(PyRuntimeError::new_err(format!(
                    "Agent '{id}' is no longer active"
                )));
            }
            Ok(kw!(py,"stopped"=>true).unbind())
        })
    }

    /// Resolve at most once and only on the event loop owning the approval queue.
    async fn _decide_approval(slf: Py<Self>, payload: Py<PyAny>) -> PyResult<Py<PyDict>> {
        let (answer, remote) = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            let data = payload.bind(py);
            let id = Self::_required_string(data, "approval_id")?;
            let approved = get(data, "approved")?;
            if !approved.is_instance_of::<pyo3::types::PyBool>() {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "approved must be a boolean",
                ));
            }
            let target = client_loop(owner)?.ok_or_else(|| {
                pyo3::exceptions::PyRuntimeError::new_err("Scan loop is not ready")
            })?;
            let aio = py.import("asyncio")?;
            let answer = kw!(py,"approval_id"=>&id,"approved"=>&approved);
            let remote = if target.is(&aio.call_method0("get_running_loop")?) {
                resolve_review(owner, &id, &approved)?;
                None
            } else {
                let op = owner.call_method1("_resolve_review", (id, approved))?;
                let future = aio.call_method1("run_coroutine_threadsafe", (op, target))?;
                Some(aio.call_method1("wrap_future", (future,))?.unbind())
            };
            Ok((answer.unbind(), remote))
        })?;
        if let Some(op) = remote {
            await_sdk::wait(op).await?;
        }
        Ok(answer)
    }

    async fn _resolve_review(slf: Py<Self>, id: Py<PyString>, approved: bool) -> PyResult<()> {
        Python::attach(|py| {
            resolve_review(
                slf.bind(py),
                id.bind(py),
                approved.into_pyobject(py)?.as_any(),
            )
        })
    }

    async fn _review_snapshot(slf: Py<Self>) -> PyResult<Py<PyDict>> {
        Python::attach(|py| {
            let owner = slf.bind(py);
            let guard = attr(&owner.getattr("coordinator")?, "action_approvals")?;
            let pending = Self::_pending_approvals(owner, true)?;
            let policy = if guard.is_truthy()? {
                guard.getattr("settings")?.getattr("on_timeout")?
            } else {
                PyString::new(py, "block").into_any()
            };
            Ok(
                kw!(py,"pending"=>pending,"can_decide"=>!guard.is_none(),"on_timeout"=>policy)
                    .unbind(),
            )
        })
    }

    /// Synchronous callbacks for the viewer's HTTP worker threads.
    fn _viewer_approval_state<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let Some(target) = client_loop(slf)? else {
            return Ok(kw!(py,"pending"=>PyList::empty(py),"can_decide"=>false).into_any());
        };
        viewer_result(&target, &slf.call_method0("_review_snapshot")?)
    }

    fn _viewer_approval_decide(
        slf: &Bound<'_, Self>,
        approval_id: &str,
        approved: bool,
    ) -> PyResult<bool> {
        let Some(target) = client_loop(slf)? else {
            return Ok(false);
        };
        let py = slf.py();
        let payload = kw!(py,"approval_id"=>approval_id,"approved"=>approved);
        let op = slf.call_method1("_decide_approval", (payload,))?;
        match viewer_result(&target, &op) {
            Ok(_) => Ok(true),
            Err(err) if err.is_instance_of::<PyValueError>(py) => Ok(false),
            Err(err) => Err(err),
        }
    }

    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Map<'_>>) -> Self {
        Self
    }

    #[staticmethod]
    fn _mount_requested(payload: &Map<'_>) -> PyResult<bool> {
        let Some(flag) = payload.get_item("mount_working_dir")? else {
            return Ok(false);
        };
        consent_flag(&flag, "mount_working_dir")
    }

    fn _request_mount_consent(slf: &Bound<'_, Self>, directory: &str) -> PyResult<()> {
        slf.setattr("pending_workspace_mount", directory)?;
        slf.setattr("setup_mode", false)?;
        slf.setattr("scan_started", true)?;
        slf.setattr("scan_state", "preparing")
    }

    /// A request is single-use. Malformed responses leave the question
    /// pending. Declining must clear any previously approved path.
    fn _record_mount_consent(slf: &Bound<'_, Self>, payload: &Map<'_>) -> PyResult<bool> {
        let path = slf.getattr("pending_workspace_mount")?;
        if path.is_none() {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "No mount confirmation is pending",
            ));
        }
        let approved = consent_flag(&get(payload, "approved")?, "approved")?;
        slf.setattr("pending_workspace_mount", slf.py().None())?;
        slf.setattr("workspace_mount", approved.then_some(path))?;
        Ok(approved)
    }

    fn _init_display(slf: &Bound<'_, Self>, args: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let projection = projection_module(py)?;
        let setup = args.getattr("needs_setup")?.is_truthy()?;
        slf.setattr("setup_mode", setup)?;
        slf.setattr("scan_started", !setup)?;
        slf.setattr("_start_in_progress", false)?;
        slf.setattr("scan_state", if setup { "setup" } else { "running" })?;
        let targets = PyList::empty(py);
        for item in args.getattr("targets_info")?.try_iter()? {
            let item = item?;
            if item.is_instance_of::<PyDict>() {
                let value = get(&item, "original")?;
                if value.is_truthy()? {
                    targets.append(value.str()?)?;
                }
            }
        }
        slf.setattr("targets", targets)?;
        for (key, choices, fallback) in [
            ("scan_mode", "SCAN_MODES", "deep"),
            ("scope_mode", "SCOPE_MODES", "auto"),
        ] {
            let requested = args.getattr(key)?.str()?;
            if projection.getattr(choices)?.contains(&requested)? {
                slf.setattr(key, requested)?;
            } else {
                slf.setattr(key, fallback)?;
            }
        }
        for key in ["instruction", "diff_base"] {
            let value = args.getattr(key)?;
            if value.is_instance_of::<PyString>() {
                slf.setattr(key, value.call_method0("strip")?)?;
            } else if key == "instruction" {
                slf.setattr(key, "")?;
            } else {
                slf.setattr(key, py.None())?;
            }
        }
        let budget = args.getattr("max_budget_usd")?;
        slf.setattr("max_budget_usd", display_budget(&budget)?)?;
        let turns = args.getattr("max_turns")?;
        if positive_integer(&turns)? {
            slf.setattr("max_turns", turns)?;
        } else {
            slf.setattr(
                "max_turns",
                py.import("strix.interface.tui.backend.controller")?
                    .getattr("DEFAULT_MAX_TURNS")?,
            )?;
        }
        // Host mounts need explicit confirmation. Never inherit a pending
        // choice or a viewer session from a previous display.
        for key in [
            "scan_loop",
            "workspace_mount",
            "pending_workspace_mount",
            "error",
            "viewer_url",
            "_viewer_httpd",
        ] {
            slf.setattr(key, py.None())?;
        }
        slf.setattr("_projection", projection.call_method0("StateProjection")?)?;
        slf.setattr("messages", PyList::empty(py))?;
        slf.setattr("_next_message_id", 1)?;
        slf.setattr("mcp_connections", PyList::empty(py))?;
        slf.setattr("viewer_status", "idle")
    }

    #[pyo3(signature=(*,report_state=None,scan_loop=None))]
    fn set_runtime(
        slf: &Bound<'_, Self>,
        report_state: Option<&Obj<'_>>,
        scan_loop: Option<&Obj<'_>>,
    ) -> PyResult<()> {
        if let Some(value) = report_state {
            slf.setattr("report_state", value)?;
        }
        if let Some(value) = scan_loop {
            slf.setattr("scan_loop", value)?;
        }
        Ok(())
    }

    #[staticmethod]
    fn _required_string<'p>(payload: &Obj<'p>, name: &str) -> PyResult<Obj<'p>> {
        let value = get(payload, name)?;
        if value.is_instance_of::<PyString>() {
            let stripped = value.call_method0("strip")?;
            if stripped.is_truthy()? {
                return Ok(stripped);
            }
        }
        Err(PyValueError::new_err(format!(
            "{name} must be a non-empty string"
        )))
    }

    fn _require_setup_mutable(slf: &Bound<'_, Self>) -> PyResult<()> {
        if !slf.getattr("setup_mode")?.is_truthy()?
            || slf.getattr("scan_started")?.is_truthy()?
            || slf.getattr("_start_in_progress")?.is_truthy()?
        {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Setup can no longer be changed after the scan starts",
            ));
        }
        Ok(())
    }

    fn close_viewer(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let httpd = slf.getattr("_viewer_httpd")?;
        if !httpd.is_none() {
            slf.setattr("_viewer_httpd", py.None())?;
            if let Err(e) = httpd
                .call_method0("shutdown")
                .and_then(|_| httpd.call_method0("server_close"))
            {
                if !e.is_instance_of::<PyException>(py) {
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Keep browser errors local to the viewer. The owning interface supplies
    /// the live callback, and the report server owns session authorization.
    fn _show_report<'p>(slf: &Bound<'p, Self>, steer: &Obj<'p>) -> PyResult<Map<'p>> {
        let py = slf.py();
        let url = slf.getattr("viewer_url")?;
        if url.is_truthy()? {
            optional(
                py,
                (|| -> PyResult<()> {
                    py.import("strix.interface.tui.backend.controller")?
                        .getattr("webbrowser")?
                        .call_method1("open", (&url,))?;
                    Ok(())
                })(),
            )?;
            return Ok(kw!(py,"status"=>"running","url"=>url));
        }
        let error = |status: &str, message: &str| -> PyResult<Map<'p>> {
            slf.setattr("viewer_status", status)?;
            Ok(kw!(py,"status"=>status,"error"=>message))
        };
        let report = slf.getattr("report_state")?;
        if report.is_none() {
            return error("failed", "Scan output is not ready");
        }
        let start = || -> PyResult<Map<'p>> {
            let server = py.import("strix.interface.viewer.server")?;
            if !server.call_method0("bundle_is_built")?.is_truthy()? {
                return error("unavailable", "Viewer UI not built");
            }
            let options = kw!(py,"open_browser"=>true,"steer_handler"=>steer,
                "approval_state"=>slf.getattr("_viewer_approval_state")?,
                "approval_decide"=>slf.getattr("_viewer_approval_decide")?);
            let (httpd, url, token): (Obj<'p>, Obj<'p>, Obj<'p>) = server
                .call_method(
                    "serve",
                    (report.call_method0("get_run_dir")?,),
                    Some(&options),
                )?
                .extract()?;
            let link = server.call_method1("authorized_url", (url, token))?;
            slf.call_method1("_viewer_started", (httpd, link))?;
            Ok(kw!(py,"status"=>slf.getattr("viewer_status")?,"url"=>slf.getattr("viewer_url")?))
        };
        match start() {
            Err(e) if e.is_instance_of::<PyException>(py) => {
                error("failed", "Viewer failed to start")
            }
            other => other,
        }
    }

    fn _viewer_started<'p>(slf: &Bound<'p, Self>, httpd: &Obj<'p>, url: &Obj<'p>) -> PyResult<()> {
        let py = slf.py();
        slf.setattr("_viewer_httpd", httpd)?;
        slf.setattr("viewer_url", url)?;
        slf.setattr("viewer_status", "running")?;
        let record = || -> PyResult<()> {
            let state = slf.getattr("report_state")?.getattr("run_record")?;
            let status = field(&state, "status")?;
            let live = !matches!(
                status.as_str(),
                "completed" | "stopped" | "failed" | "interrupted"
            );
            let opts = kw!(py,"source"=>"tui","live"=>live);
            py.import("strix.telemetry")?
                .getattr("posthog")?
                .call_method("viewer_opened", (), Some(&opts))?;
            Ok(())
        };
        if let Err(e) = record() {
            if !e.is_instance_of::<PyException>(py) {
                return Err(e);
            }
        }
        Ok(())
    }

    fn set_change_callback(slf: &Bound<'_, Self>, callback: &Obj<'_>) -> PyResult<()> {
        slf.setattr("_on_change", callback)
    }
    fn notify_changed(slf: &Bound<'_, Self>) -> PyResult<()> {
        let cb = slf.getattr("_on_change")?;
        if !cb.is_none() {
            cb.call0()?;
        }
        Ok(())
    }
    fn set_mcp_connections(slf: &Bound<'_, Self>, roster: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let rows = PyList::empty(py);
        let int = py.import("builtins")?.getattr("int")?;
        for item in roster.try_iter()? {
            let e = item?;
            if !e.is_instance_of::<PyDict>() {
                continue;
            }
            let name = get(&e, "name")?;
            if !name.is_truthy()? {
                continue;
            }
            let count = get(&e, "tool_count")?;
            let row =
                kw!(py,"name"=>name.str()?,"tool_count"=>0,"dead"=>get(&e,"dead")?.is_truthy()?);
            if count.is_truthy()? {
                row.set_item("tool_count", int.call1((count,))?)?;
            }
            rows.append(row)?;
        }
        slf.setattr("mcp_connections", rows)?;
        slf.call_method0("notify_changed")?;
        Ok(())
    }
    fn fail_preparation(slf: &Bound<'_, Self>, detail: &Obj<'_>) -> PyResult<()> {
        slf.setattr("scan_state", "failed")?;
        slf.setattr("error", detail)?;
        slf.call_method0("notify_changed")?;
        Ok(())
    }
    #[pyo3(signature=(text,level="info"))]
    fn add_message(slf: &Bound<'_, Self>, text: &Obj<'_>, level: &str) -> PyResult<()> {
        slf.call_method1("_append_message", (text, level))?;
        slf.call_method0("notify_changed")?;
        Ok(())
    }
    fn _append_message<'p>(slf: &Bound<'p, Self>, text: &Obj<'p>, level: &Obj<'p>) -> PyResult<()> {
        let py = slf.py();
        let pair = projection::project(
            &projection_module(py)?,
            "wire",
            PyList::new(py, [text, level])?.as_any(),
        )?;
        let id: u64 = slf.getattr("_next_message_id")?.extract()?;
        let items = slf.getattr("messages")?;
        let row = kw!(py,
            "id" => format!("message-{id}"),
            "text" => pair.get_item(0)?,
            "level" => pair.get_item(1)?,
        );
        items.call_method1("append", (row,))?;
        slf.setattr("_next_message_id", id + 1)?;
        slf.setattr("messages", tail(&items, 200)?)
    }
    fn snapshot<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let frame = slf
            .call_method1("state_frame", (0, py.None()))?
            .get_item(1)?;
        py.import("json")?
            .call_method1("loads", (frame,))?
            .get_item("payload")?
            .get_item("state")
    }
    fn state_frame<'p>(
        slf: &Bound<'p, Self>,
        revision: u64,
        previous: &Obj<'p>,
    ) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let module = py.import("strix.interface.tui.backend.controller")?;
        let model = optional(py, model_name(&module))?;
        let report = slf.getattr("report_state")?;
        let usage = usage(&report)?;
        let subscription = optional(
            py,
            module
                .call_method1("is_subscription_run", (&report,))
                .and_then(|v| v.is_truthy()),
        )?;
        let approvals = slf.call_method0("_pending_approvals")?;
        let guard = attr(&slf.getattr("coordinator")?, "action_approvals")?;
        let targets = slf.getattr("targets")?;
        let mount = slf.getattr("pending_workspace_mount")?;
        let state = kw!(py,
            "targets"=>head(&targets,16)?,"target_count"=>targets.len()?,
            "working_dir"=>py.import("pathlib")?.getattr("Path")?.call_method0("cwd")?.str()?,
            "pending_mount"=>if mount.is_truthy()?{mount}else{PyString::new(py,"").into_any()},
            "pending_approvals"=>head(&approvals,8)?,"pending_approval_count"=>approvals.len()?,
            "approval_on_timeout"=>if guard.is_truthy()?{guard.getattr("settings")?.getattr("on_timeout")?}else{PyString::new(py,"block").into_any()},
            "model"=>model,"caido_url"=>attr(&report,"caido_url")?,
            "messages"=>messages(&slf.getattr("messages")?)?,
            "usage"=>usage,"subscription"=>subscription,
            "connections"=>connections(&slf.getattr("mcp_connections")?)?
        );
        for k in [
            "setup_mode",
            "scan_started",
            "scan_state",
            "instruction",
            "scan_mode",
            "max_budget_usd",
            "max_turns",
            "scope_mode",
            "diff_base",
            "viewer_status",
            "viewer_url",
            "error",
        ] {
            state.set_item(k, slf.getattr(k)?)?;
        }
        slf.getattr("_projection")?
            .call_method1("frame", (state, revision, previous))
    }
    #[pyo3(signature=(*,full_summary=false))]
    fn _pending_approvals<'p>(slf: &Bound<'p, Self>, full_summary: bool) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let guard = attr(&slf.getattr("coordinator")?, "action_approvals")?;
        let rows = PyList::empty(py);
        if guard.is_none() {
            return Ok(rows.into_any());
        }
        // Do not send raw approval arguments to the projection worker.
        for item in guard.call_method0("pending")?.try_iter()? {
            let item = item?;
            let row = PyDict::new(py);
            for k in [
                "approval_id",
                "agent_id",
                "agent_name",
                "tool",
                "summary",
                "risky",
                "category",
                "reason",
                "expires_at",
            ] {
                row.set_item(k, get(&item, k)?)?;
            }
            row.set_item("truncated", get(&item, "truncated")?.is_truthy()?)?;
            rows.append(row)?;
        }
        if rows.is_empty() {
            return Ok(rows.into_any());
        }
        let result = projection::project(&projection_module(py)?, "approvals", &rows)?;
        if full_summary {
            if result.len()? != rows.len() {
                return Err(PyValueError::new_err("Approval projection length mismatch"));
            }
            for (i, row) in rows.iter().enumerate() {
                result
                    .get_item(i)?
                    .set_item("summary", row.get_item("summary")?)?;
            }
        }
        Ok(result)
    }
    fn collection<'p>(slf: &Bound<'p, Self>, name: &str) -> PyResult<Obj<'p>> {
        let m = projection_module(slf.py())?;
        if name == "events" {
            let events = slf.getattr("live_view")?.getattr("events")?;
            return Ok(projection::project_items(&m, events.cast()?)?.into_any());
        }
        let source = slf.call_method1("snapshot_source", (name,))?;
        Ok(projection::project_snapshot(&m, name, source.cast()?)?
            .0
            .into_any())
    }
    fn snapshot_source<'p>(slf: &Bound<'p, Self>, name: &str) -> PyResult<Obj<'p>> {
        let py = slf.py();
        match name {
            "agents" => agent_rows(slf.as_any()),
            "vulnerabilities" => {
                let report = slf.getattr("report_state")?;
                if report.is_none() {
                    return Ok(PyList::empty(py).into_any());
                }
                tail(
                    &report.getattr("vulnerability_reports")?,
                    projection_module(py)?
                        .getattr("MAX_TERMINAL_VULNERABILITIES")?
                        .extract()?,
                )
            }
            _ => Err(PyValueError::new_err(format!("Unknown collection: {name}"))),
        }
    }
    fn collection_snapshot<'p>(slf: &Bound<'p, Self>, name: &str) -> PyResult<(Obj<'p>, Obj<'p>)> {
        let py = slf.py();
        if name != "events" {
            return Ok((
                py.None().into_bound(py),
                slf.call_method1("collection", (name,))?,
            ));
        }
        let m = projection_module(py)?;
        let pair = slf.getattr("live_view")?.call_method(
            "event_snapshot",
            (),
            Some(&kw!(py,"limit"=>m.getattr("MAX_TERMINAL_EVENTS")?)),
        )?;
        Ok((
            pair.get_item(0)?,
            projection::project_items(&m, pair.get_item(1)?.cast()?)?.into_any(),
        ))
    }
    fn event_changes<'p>(slf: &Bound<'p, Self>, cursor: &Obj<'p>) -> PyResult<(Obj<'p>, Obj<'p>)> {
        let pair = slf
            .getattr("live_view")?
            .call_method1("event_changes_since", (cursor,))?;
        Ok((
            pair.get_item(0)?,
            tail(
                &pair.get_item(1)?,
                projection_module(slf.py())?
                    .getattr("MAX_TERMINAL_EVENTS")?
                    .extract()?,
            )?,
        ))
    }
}

#[test]
fn snapshots_bound_rows_and_drop_private_fields() -> PyResult<()> {
    Python::attach(|py| {
        let items = PyList::empty(py);
        for i in 0..40 {
            items.append(kw!(py, "name" => i, "tool_count" => i, "dead" => false,
                "id" => i, "text" => "example", "private" => "secret"))?;
        }
        let roster = connections(&items)?;
        assert_eq!(roster.len(), 32);
        assert_eq!(
            roster.get_item(31)?.get_item("name")?.extract::<usize>()?,
            31
        );
        assert!(!roster.get_item(0)?.contains("private")?);
        let messages = messages(&items)?;
        assert_eq!(messages.len(), 10);
        assert!(messages.get_item(0)?.get_item("id")?.eq("30")?);
        assert!(messages.get_item(9)?.get_item("level")?.eq("info")?);
        assert!(!messages.get_item(0)?.contains("private")?);
        assert_eq!(items.len(), 40);
        Ok(())
    })
}
#[test]
fn model_lookup_only_suppresses_ordinary_exceptions() -> PyResult<()> {
    Python::attach(|py| {
        assert_eq!(
            optional::<String>(py, Err(PyValueError::new_err("missing")))?,
            ""
        );
        assert!(optional::<String>(py, Err(PyKeyboardInterrupt::new_err(()))).is_err());
        Ok(())
    })
}

fn positive_integer(value: &Obj<'_>) -> PyResult<bool> {
    use pyo3::types::{PyBool, PyInt};
    Ok(value.is_instance_of::<PyInt>() && !value.is_instance_of::<PyBool>() && value.gt(0)?)
}

fn display_budget(value: &Obj<'_>) -> PyResult<Option<f64>> {
    use pyo3::types::{PyBool, PyFloat, PyInt};
    if value.is_instance_of::<PyBool>()
        || !(value.is_instance_of::<PyInt>() || value.is_instance_of::<PyFloat>())
    {
        return Ok(None);
    }
    let amount = value.extract::<f64>()?;
    Ok((amount.is_finite() && amount > 0.).then_some(amount))
}

#[test]
fn display_limits_exclude_flags_and_non_finite_amounts() -> PyResult<()> {
    Python::attach(|py| {
        let flag = true.into_pyobject(py)?;
        assert!(!positive_integer(&flag)? && display_budget(&flag)?.is_none());
        for n in [f64::INFINITY, f64::NAN, -1., 0.] {
            assert_eq!(display_budget(&n.into_pyobject(py)?.into_any())?, None);
        }
        assert_eq!(
            display_budget(&2.5f64.into_pyobject(py)?.into_any())?,
            Some(2.5)
        );
        Ok(())
    })
}

#[test]
fn mount_consent_rejects_truthy_values_and_replays() -> PyResult<()> {
    Python::attach(|py| {
        let base = py.get_type::<DisplayState>();
        let owner = base
            .get_type()
            .call1(("Controller", (&base,), PyDict::new(py)))?
            .call0()?;
        let answer = PyDict::new(py);
        assert!(!DisplayState::_mount_requested(&answer)?);
        owner.call_method1("_request_mount_consent", ("sample",))?;
        for value in [
            1i64.into_pyobject(py)?.into_any(),
            PyString::new(py, "true").into_any(),
        ] {
            answer.set_item("approved", value)?;
            assert!(owner
                .call_method1("_record_mount_consent", (&answer,))
                .is_err());
            assert!(owner.getattr("pending_workspace_mount")?.eq("sample")?);
        }
        answer.set_item("approved", false)?;
        assert!(!owner
            .call_method1("_record_mount_consent", (&answer,))?
            .is_truthy()?);
        assert!(owner.getattr("workspace_mount")?.is_none());
        answer.set_item("approved", true)?;
        assert!(owner
            .call_method1("_record_mount_consent", (&answer,))
            .is_err());
        Ok(())
    })
}

/// Retain the UI lock while Python awaits an application callback on its
/// own task. Cancellation must unlock setup without reporting a failure.
#[pyclass(module = "strix.interface.tui.backend")]
struct SetupActivity {
    owner: Py<DisplayState>,
    verification: bool,
}

#[pymethods]
impl SetupActivity {
    fn __enter__(&self, py: Python<'_>) -> PyResult<()> {
        let owner = self.owner.bind(py);
        if owner.getattr("_start_in_progress")?.is_truthy()? {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "Scan is already starting or running",
            ));
        }
        owner.setattr("_start_in_progress", true)
    }
    fn __exit__(&self, _kind: &Obj<'_>, error: &Obj<'_>, _trace: &Obj<'_>) -> PyResult<()> {
        let owner = self.owner.bind(error.py());
        let report = || -> PyResult<()> {
            if !self.verification
                && error.is_instance_of::<PyException>()
                && !owner.getattr("setup_mode")?.is_truthy()?
            {
                owner.call_method1("fail_preparation", (error.str()?,))?;
            }
            Ok(())
        };
        let result = report();
        owner.setattr("_start_in_progress", false)?;
        result?;
        if !self.verification && error.is_none() {
            owner.setattr("setup_mode", false)?;
            owner.setattr("scan_started", true)?;
            owner.setattr("scan_state", "running")?;
        }
        Ok(())
    }
}

#[test]
fn setup_cancellation_releases_busy_state() -> PyResult<()> {
    Python::attach(|py| {
        let base = py.get_type::<DisplayState>();
        let owner = base
            .get_type()
            .call1(("Controller", (&base,), PyDict::new(py)))?
            .call0()?;
        owner.setattr("_start_in_progress", false)?;
        owner.setattr("setup_mode", true)?;
        owner.setattr("scan_started", false)?;
        let activity = owner.call_method0("_setup_activity")?;
        activity.call_method0("__enter__")?;
        assert!(owner.call_method0("_require_setup_mutable").is_err());
        let cancel = py.import("asyncio")?.call_method0("CancelledError")?;
        activity.call_method1("__exit__", (cancel.get_type(), cancel, py.None()))?;
        owner.call_method0("_require_setup_mutable")?;
        activity.call_method0("__enter__")?;
        activity.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        assert!(owner.getattr("scan_started")?.is_truthy()?);
        assert!(!owner.getattr("_start_in_progress")?.is_truthy()?);
        Ok(())
    })
}
