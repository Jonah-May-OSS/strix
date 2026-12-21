//! Read-only rendering of runtime snapshots and approval history.
use super::*;
use pyo3::types::{PySlice, PyTuple};

fn runtime(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.tui.runtime")
}

fn approval_label(owner: &Obj<'_>, event: &Obj<'_>, kind: &str) -> PyResult<String> {
    let category = event
        .call_method1("get", ("category", ""))?
        .str()?
        .to_string()
        .replace('_', " ");
    match kind {
        "requested" => Ok(format!(
            "Waiting for approval: {} ({category})",
            event.get_item("summary")?
        )),
        "blocked" => Ok(format!("Blocked automatically ({category})")),
        "resolved" => match text(&get(event, "decision")?)?.as_str() {
            decision @ ("approved" | "denied") => {
                let action = if decision == "approved" {
                    "Approved"
                } else {
                    "Denied"
                };
                let who = if get(event, "decided_by")?.eq("terminal")? {
                    "you"
                } else {
                    "a person"
                };
                Ok(format!("{action} by {who}"))
            }
            "timed_out" => {
                let guard = owner.getattr("coordinator")?.getattr("action_approvals")?;
                let minutes = if guard.is_none() {
                    5.0
                } else {
                    guard
                        .getattr("settings")?
                        .getattr("timeout_seconds")?
                        .extract::<f64>()?
                        / 60.0
                };
                let action = if guard.is_truthy()?
                    && guard
                        .getattr("settings")?
                        .getattr("on_timeout")?
                        .eq("allow")?
                {
                    "Allowed"
                } else {
                    "Blocked"
                };
                let label = owner
                    .py()
                    .import("builtins")?
                    .call_method1("format", (minutes, "g"))?;
                Ok(format!("{action}: no answer within {label} minutes"))
            }
            _ => Ok("Blocked: agent or scan stopped".into()),
        },
        _ => Ok(String::new()),
    }
}

fn save_history(report: &Obj<'_>, agent: &str, content: &str, event: &Obj<'_>) -> PyResult<()> {
    let py = report.py();
    let summary = if event.contains("summary")? {
        Some(text(&event.get_item("summary")?)?)
    } else {
        None
    };
    runtime(py)?.call_method(
        "record_approval_history",
        (report.call_method0("get_run_dir")?, agent, content),
        Some(&kw!(py,"summary"=>summary)),
    )?;
    Ok(())
}
fn display_scan_status(
    owner: &Obj<'_>,
    parents: &Map<'_>,
    statuses: &Map<'_>,
    errors: &Obj<'_>,
) -> PyResult<bool> {
    let controller = owner.getattr("controller")?;
    let report = owner.getattr("report_state")?;
    let completed =
        !report.is_none() && get(&report.getattr("run_record")?, "status")?.eq("completed")?;
    let root = parents
        .iter()
        .find(|(_, parent)| parent.is_none())
        .map(|(id, _)| id);
    let status = match &root {
        Some(id) => text(&statuses.call_method1("get", (id,))?)?,
        None => String::new(),
    };
    let current = controller.getattr("scan_state")?.extract::<String>()?;
    let next = match status.as_str() {
        "failed" | "crashed" => {
            if let Some(id) = root {
                let detail = errors.call_method1("get", (id,))?;
                if detail.is_truthy()? {
                    controller.setattr("error", detail)?;
                }
            }
            "failed"
        }
        "running" | "waiting" | "budget_paused" if current == "failed" => {
            controller.setattr("error", owner.py().None())?;
            "running"
        }
        _ if current == "failed" => return Ok(false),
        _ if completed => "completed",
        "stopped" => "stopped",
        "completed" => {
            controller.setattr("error", "Scan ended without a completed report")?;
            "failed"
        }
        _ => return Ok(false),
    };
    if current == next {
        return Ok(false);
    }
    controller.setattr("scan_state", next)?;
    Ok(true)
}

#[pyclass(
    name = "_RuntimeDisplay",
    module = "strix.interface.tui.backend",
    subclass
)]
pub(super) struct RuntimeDisplay;

fn configured_model(py: Python<'_>) -> PyResult<String> {
    let model = runtime(py)?
        .call_method0("load_settings")?
        .getattr("llm")?
        .getattr("model")?;
    if !model.is_truthy()? {
        return Ok(String::new());
    }
    model.call_method0("strip")?.extract()
}

fn log_failure(py: Python<'_>, message: &str, err: &PyErr) -> PyResult<()> {
    runtime(py)?.getattr("logger")?.call_method(
        "exception",
        (message,),
        Some(&kw!(py,"exc_info"=>err.value(py))),
    )?;
    Ok(())
}

async fn sync_snapshot(owner: &Py<RuntimeDisplay>) -> PyResult<Py<PyAny>> {
    let op = Python::attach(|py| owner.call_method0(py, "_sync_agent_state"))?;
    await_sdk::wait(op).await
}

impl RuntimeDisplay {
    async fn verify_model(owner: &Py<Self>, background: bool) -> PyResult<()> {
        let result = async {
            let op = Python::attach(|py| owner.call_method0(py, "_preflight_model"))?;
            await_sdk::wait(op).await
        }
        .await;
        Python::attach(|py| {
            let controller = owner.bind(py).getattr("controller")?;
            match result {
                Ok(_) => {
                    if background {
                        controller.call_method1("add_message", ("Model connection verified",))?;
                    }
                }
                Err(err) if err.is_instance_of::<PyException>(py) => {
                    log_failure(py, "Go TUI setup model preflight failed", &err)?;
                    let message = format!("Model connection failed: {}", err.value(py));
                    if background {
                        controller.call_method1("add_message", (message, "error"))?;
                    } else {
                        runtime(py)?.call_method1(
                            "report_error",
                            ("model_connection_failed", err.value(py)),
                        )?;
                        let failure = pyo3::exceptions::PyRuntimeError::new_err(message);
                        failure.set_cause(py, Some(err));
                        return Err(failure);
                    }
                }
                Err(err) => return Err(err),
            }
            Ok(())
        })
    }
}

#[pymethods]
impl RuntimeDisplay {
    /// Keep callbacks and task references in the GC-visible instance dictionary.
    fn _init_runtime(slf: &Bound<'_, Self>, args: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let m = runtime(py)?;
        slf.setattr("args", args)?;
        slf.setattr("live_view", m.call_method0("TuiLiveView")?)?;
        slf.setattr("coordinator", m.call_method0("AgentCoordinator")?)?;
        for field in [
            "report_state",
            "scan_task",
            "scan_error",
            "_setup_preflight",
        ] {
            slf.setattr(field, py.None())?;
        }
        slf.setattr("scan_config", PyDict::new(py))?;
        slf.setattr("_last_sync_fingerprint", "")?;
        for field in ["_error_noted_agents", "_output_syncs"] {
            slf.setattr(field, pyo3::types::PySet::empty(py)?)?;
        }
        slf.setattr("model_verified", false)?;
        let options = kw!(py,
            "live_view"=>slf.getattr("live_view")?,
            "coordinator"=>slf.getattr("coordinator")?,
            "on_start"=>slf.getattr("start_from_setup")?,
            "on_verify"=>slf.getattr("ensure_model_verified")?,
            "on_quit"=>slf.getattr("quit")?);
        let controller = m.call_method("TuiController", (args,), Some(&options))?;
        slf.setattr("controller", &controller)?;
        slf.setattr("server", m.call_method1("TuiBackendServer", (controller,))?)
    }

    // Work on a copy so failed validation leaves the visible settings intact.
    fn _setup_candidate<'py>(slf: &Bound<'py, Self>) -> PyResult<(Obj<'py>, bool)> {
        let py = slf.py();
        let args = py
            .import("copy")?
            .call_method1("deepcopy", (slf.getattr("args")?,))?;
        let ui = slf.getattr("controller")?;
        for name in [
            "scan_mode",
            "instruction",
            "max_budget_usd",
            "max_turns",
            "scope_mode",
            "diff_base",
        ] {
            args.setattr(name, ui.getattr(name)?)?;
        }
        // Preserve the typed transcript before any diff-scope prefix.
        let instruction = args.getattr("instruction")?;
        args.setattr(
            "user_instruction",
            instruction.is_truthy()?.then_some(instruction),
        )?;
        let existing = PyList::empty(py);
        for item in args.getattr("targets_info")?.try_iter()? {
            let target = item?;
            if let Ok(dict) = target.cast::<PyDict>() {
                if let Some(original) = dict.get_item("original")? {
                    if original.is_truthy()? {
                        existing.append(original.str()?)?;
                    }
                }
            }
        }
        Ok((args, ui.getattr("targets")?.ne(existing)?))
    }
    fn init_run_state(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let display = runtime(py)?.getattr("display")?;
        let config = display.call_method(
            "report_config",
            (slf.getattr("args")?,),
            Some(&kw!(py,"tui"=>true)),
        )?;
        slf.setattr("scan_config", config)?;
        slf.call_method0("_hydrate_report")?;
        Ok(())
    }

    #[staticmethod]
    async fn _wait_terminal(process: Py<PyAny>) -> PyResult<()> {
        let op = Python::attach(|py| {
            runtime(py)?
                .call_method1("wait_process", (process,))
                .map(Bound::unbind)
        })?;
        let code = await_sdk::wait(op).await?;
        Python::attach(|py| {
            runtime(py)?
                .call_method1("check_return_code", (code,))
                .map(|_| ())
        })
    }

    /// The caller's bare raise preserves cancellation and post-activation errors.
    async fn _terminal_failed(slf: Py<Self>, process: Py<PyAny>, exc: Py<PyAny>) -> PyResult<()> {
        let op = Python::attach(|py| {
            runtime(py)?
                .call_method1("terminate_process", (process,))
                .map(Bound::unbind)
        })?;
        await_sdk::wait(op).await?;
        Python::attach(|py| {
            let err = PyErr::from_value(exc.into_bound(py));
            if err.is_instance_of::<PyException>(py)
                && !slf
                    .bind(py)
                    .getattr("server")?
                    .getattr("activated")?
                    .is_truthy()?
            {
                let failure = PyErr::from_value(
                    runtime(py)?
                        .call_method1("GoTuiPreActivationError", (err.value(py).str()?,))?,
                );
                failure.set_cause(py, Some(err));
                return Err(failure);
            }
            Ok(())
        })
    }

    async fn _close_terminal(
        slf: Py<Self>,
        connection: Py<PyAny>,
        prepare: Py<PyAny>,
        sync: Py<PyAny>,
    ) -> PyResult<()> {
        let cancel = Python::attach(|py| {
            if !connection.is_none(py) {
                connection.call_method0(py, "close")?;
            }
            slf.call_method1(py, "_cancel_tasks", (prepare, sync))
        })?;
        await_sdk::wait(cancel).await?;
        await_sdk::wait(Python::attach(|py| slf.call_method0(py, "quit"))?).await?;
        await_sdk::wait(Python::attach(|py| {
            slf.getattr(py, "server")?.call_method0(py, "close")
        })?)
        .await?;
        Ok(())
    }

    fn _display_finished(slf: &Bound<'_, Self>) -> PyResult<()> {
        let ui = slf.getattr("controller")?;
        if ui.getattr("scan_state")?.eq("running")? {
            ui.setattr("scan_state", "stopped")?;
        }
        Ok(())
    }

    fn _display_interrupted(slf: &Bound<'_, Self>) -> PyResult<()> {
        let report = slf.getattr("report_state")?;
        let completed = !report.is_none()
            && report
                .getattr("run_record")?
                .call_method1("get", ("status",))?
                .eq("completed")?;
        slf.getattr("controller")?.setattr(
            "scan_state",
            if completed { "completed" } else { "stopped" },
        )
    }

    fn _display_failure(slf: &Bound<'_, Self>, exc: &Obj<'_>) -> PyResult<()> {
        let m = runtime(slf.py())?;
        m.getattr("logger")?
            .call_method1("exception", ("Go TUI scan failed",))?;
        m.call_method1("report_error", ("unhandled_exception", exc))?;
        let report = slf.getattr("report_state")?;
        if !report.is_none() && report.getattr("scan_ended_exit_reason")?.is_none() {
            report.setattr("scan_ended_exit_reason", "error")?;
        }
        slf.setattr("scan_error", exc)?;
        let ui = slf.getattr("controller")?;
        ui.setattr("error", exc.str()?)?;
        ui.setattr("scan_state", "failed")
    }

    async fn quit(slf: Py<Self>) -> PyResult<()> {
        let task = Python::attach(|py| -> PyResult<_> {
            let owner = slf.bind(py);
            owner.getattr("controller")?.call_method0("close_viewer")?;
            owner
                .getattr("coordinator")?
                .call_method0("mark_shutting_down")?;
            let task = owner.getattr("scan_task")?;
            if task.is_none() {
                return Ok(None);
            }
            if !task.call_method0("done")?.is_truthy()? {
                task.call_method0("cancel")?;
            }
            Ok(Some(task.unbind()))
        })?;
        if let Some(task) = task {
            frames::join_cancelled(task).await?;
        }
        Ok(())
    }

    #[staticmethod]
    #[pyo3(signature=(*tasks))]
    async fn _cancel_tasks(tasks: Py<PyTuple>) -> PyResult<()> {
        let tasks = Python::attach(|py| {
            tasks
                .bind(py)
                .iter()
                .filter(|v| !v.is_none())
                .map(Bound::unbind)
                .collect::<Vec<_>>()
        });
        for task in tasks {
            Python::attach(|py| task.call_method0(py, "cancel"))?;
            frames::join_cancelled(task).await?;
        }
        Ok(())
    }

    /// The background check reports failures in the setup log. A foreground
    /// check joins it without propagating cancellation to the background task.
    async fn check_setup_model(slf: Py<Self>) -> PyResult<()> {
        if Python::attach(|py| configured_model(py).map(|s| s.is_empty()))? {
            return Ok(());
        }
        Self::verify_model(&slf, true).await
    }

    async fn ensure_model_verified(slf: Py<Self>) -> PyResult<()> {
        let pending = Python::attach(|py| -> PyResult<_> {
            let task = slf.bind(py).getattr("_setup_preflight")?;
            if task.is_none() || task.call_method0("done")?.is_truthy()? {
                return Ok(None);
            }
            Ok(Some(
                py.import("asyncio")?
                    .call_method1("shield", (task,))?
                    .unbind(),
            ))
        })?;
        if let Some(task) = pending {
            await_sdk::wait(task).await?;
        }
        if Python::attach(|py| slf.bind(py).getattr("model_verified")?.is_truthy())? {
            return Ok(());
        }
        Self::verify_model(&slf, false).await
    }

    async fn _preflight_model(slf: Py<Self>) -> PyResult<()> {
        let op = Python::attach(|py| -> PyResult<_> {
            let model = configured_model(py)?;
            slf.bind(py)
                .getattr("controller")?
                .call_method1("add_message", ("Verifying model connection...",))?;
            let m = runtime(py)?;
            m.call_method1("set_scan_phase", ("preflight",))?;
            Ok(m.call_method1("preflight_model_connection", (model,))?
                .unbind())
        })?;
        await_sdk::wait(op).await?;
        Python::attach(|py| slf.bind(py).setattr("model_verified", true))
    }

    async fn _sync_agent_state(slf: Py<Self>) -> PyResult<bool> {
        let op = Python::attach(|py| {
            slf.bind(py)
                .getattr("coordinator")?
                .call_method0("graph_snapshot")
                .map(Bound::unbind)
        })?;
        let snapshot = await_sdk::wait(op).await?;
        Python::attach(|py| {
            slf.bind(py)
                .call_method1("_apply_display_state", snapshot.bind(py).cast::<PyTuple>()?)?
                .is_truthy()
        })
    }

    async fn _sync_and_notify(slf: Py<Self>) -> PyResult<()> {
        let result = sync_snapshot(&slf).await;
        Python::attach(|py| {
            if let Err(err) = result {
                if !err.is_instance_of::<PyException>(py) {
                    return Err(err);
                }
            }
            slf.bind(py)
                .getattr("controller")?
                .call_method0("notify_changed")?;
            Ok(())
        })
    }

    async fn sync_state(slf: Py<Self>) -> PyResult<()> {
        loop {
            let active = Python::attach(|py| -> PyResult<bool> {
                let task = slf.bind(py).getattr("scan_task")?;
                Ok(!task.is_none() && !task.call_method0("done")?.is_truthy()?)
            })?;
            if active {
                let result = sync_snapshot(&slf).await;
                Python::attach(|py| -> PyResult<()> {
                    let owner = slf.bind(py);
                    let changed = match result {
                        Ok(value) => value.is_truthy(py)?,
                        Err(err) if err.is_instance_of::<PyException>(py) => {
                            log_failure(py, "Go TUI agent-state sync failed", &err)?;
                            owner.getattr("controller")?.setattr(
                                "error",
                                format!("Agent-state sync failed: {}", err.value(py)),
                            )?;
                            true
                        }
                        Err(err) => return Err(err),
                    };
                    owner.call_method1("_notify_if_changed", (changed,))?;
                    Ok(())
                })?;
            }
            let delay = Python::attach(|py| {
                py.import("asyncio")?
                    .call_method1("sleep", (0.5,))
                    .map(Bound::unbind)
            })?;
            await_sdk::wait(delay).await?;
        }
    }

    #[new]
    #[pyo3(signature=(*_args, **_kwargs))]
    fn new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Map<'_>>) -> Self {
        Self
    }

    fn run(slf: &Bound<'_, Self>) -> terminal::TerminalRun {
        terminal::TerminalRun::new(slf.as_any())
    }

    fn _hydrate_report(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let m = runtime(py)?;
        let config = slf.getattr("scan_config")?;
        let report = m.call_method1("ReportState", (config.get_item("run_name")?,))?;
        slf.setattr("report_state", &report)?;
        report.call_method0("hydrate_from_run_dir")?;
        report.call_method1("set_scan_config", (config,))?;
        report.call_method0("save_run_data")?;
        m.call_method1("set_global_report_state", (&report,))?;
        slf.getattr("live_view")?.call_method1(
            "hydrate_from_run_dir",
            (report.call_method0("get_run_dir")?,),
        )?;
        let controller = slf.getattr("controller")?;
        let kw = kw!(py,"report_state"=>&report,"scan_loop"=>py.import("asyncio")?.call_method0("get_running_loop")?);
        controller.call_method("set_runtime", (), Some(&kw))?;
        let changed = slf.getattr("_report_changed")?;
        for field in [
            "vulnerability_found_callback",
            "vulnerability_updated_callback",
            "vulnerability_deleted_callback",
        ] {
            report.setattr(field, &changed)?;
        }
        controller.call_method0("notify_changed")?;
        Ok(())
    }

    fn _report_changed(slf: &Bound<'_, Self>, _report: &Obj<'_>) -> PyResult<()> {
        slf.getattr("controller")?.call_method0("notify_changed")?;
        Ok(())
    }

    fn capture_event(slf: &Bound<'_, Self>, agent_id: &Obj<'_>, event: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        slf.getattr("live_view")?
            .call_method1("ingest_sdk_event", (agent_id, event))?;
        if attr(&attr(event, "item")?, "type")?.eq("tool_call_output_item")? {
            // Publish the status alongside the output that changed it. Keep the
            // refresh alive until the event loop has delivered its callback.
            let loop_ = py.import("asyncio")?.call_method0("get_running_loop")?;
            let task =
                loop_.call_method1("create_task", (slf.call_method0("_sync_and_notify")?,))?;
            let pending = slf.getattr("_output_syncs")?;
            pending.call_method1("add", (&task,))?;
            task.call_method1("add_done_callback", (pending.getattr("discard")?,))?;
        } else {
            slf.getattr("controller")?.call_method0("notify_changed")?;
        }
        Ok(())
    }

    fn _notify_if_changed(slf: &Bound<'_, Self>, changed: bool) -> PyResult<()> {
        let fingerprint = slf.call_method0("_runtime_sync_fingerprint")?;
        let different = !fingerprint.eq(slf.getattr("_last_sync_fingerprint")?)?;
        if different {
            slf.setattr("_last_sync_fingerprint", fingerprint)?;
        }
        if changed || different {
            slf.getattr("controller")?.call_method0("notify_changed")?;
        }
        Ok(())
    }

    fn capture_approval(slf: &Bound<'_, Self>, event: &Obj<'_>) -> PyResult<()> {
        let py = slf.py();
        let kind = text(&event.get_item("type")?)?;
        let content = approval_label(slf.as_any(), event, &kind)?;
        if !content.is_empty() {
            let agent = text(&event.get_item("agent_id")?)?;
            slf.getattr("live_view")?
                .call_method1("record_approval", (&agent, &content))?;
            let report = slf.getattr("report_state")?;
            if !report.is_none() && matches!(kind.as_str(), "blocked" | "resolved") {
                if let Err(err) = save_history(&report, &agent, &content, event) {
                    if !err.is_instance_of::<PyOSError>(py) {
                        return Err(err);
                    }
                    runtime(py)?.getattr("logger")?.call_method(
                        "error",
                        ("Could not save approval history",),
                        Some(&kw!(py,"exc_info"=>err.value(py))),
                    )?;
                }
            }
        }
        slf.getattr("controller")?.call_method0("notify_changed")?;
        Ok(())
    }
    fn capture_mcp_status(slf: &Bound<'_, Self>, roster: &Obj<'_>) -> PyResult<()> {
        slf.getattr("controller")?
            .call_method1("set_mcp_connections", (roster,))?;
        Ok(())
    }
    fn _with_provider_pause<'p>(
        slf: &Bound<'p, Self>,
        statuses: &Map<'p>,
        errors: &Map<'p>,
    ) -> PyResult<Map<'p>> {
        let coord = slf.getattr("coordinator")?;
        if coord.getattr("pause_reason")?.is_none() {
            return Ok(errors.clone());
        }
        let detail = coord.getattr("pause_detail")?;
        let mut message = String::from("LLM provider account is out of quota or credits");
        if detail.is_truthy()? {
            message.push_str(": ");
            message.push_str(&text(&detail.get_item(PySlice::new(
                slf.py(),
                0,
                300,
                1,
            ))?)?);
        }
        let result = errors.copy()?;
        for (agent, status) in statuses.iter() {
            if status.eq("budget_paused")? {
                result.set_item(agent, &message)?;
            }
        }
        Ok(result)
    }
    fn _apply_display_state(
        slf: &Bound<'_, Self>,
        parents: &Map<'_>,
        statuses: &Map<'_>,
        names: &Map<'_>,
        errors: &Map<'_>,
    ) -> PyResult<bool> {
        let py = slf.py();
        let errors = slf.call_method1("_with_provider_pause", (statuses, errors))?;
        let coord = slf.getattr("coordinator")?;
        let view = slf.getattr("live_view")?;
        let noted = slf.getattr("_error_noted_agents")?;
        let effort = runtime(py)?.getattr("_effort_fraction")?;
        let mut changed = false;
        for (agent, status) in statuses.iter() {
            let error = errors.call_method1("get", (&agent,))?;
            let rt = coord.getattr("runtimes")?.call_method1("get", (&agent,))?;
            let model = if rt.is_truthy()? {
                rt.getattr("model")?
            } else {
                py.None().into_bound(py)
            };
            let meta = coord
                .getattr("metadata")?
                .call_method1("get", (&agent, PyDict::new(py)))?;
            let args = kw!(py,
                "name"=>names.call_method1("get",(&agent,&agent))?,
                "model"=>&model,"effort_fraction"=>effort.call1((&model,meta))?,
                "parent_id"=>parents.call_method1("get",(&agent,))?,
                "status"=>status.str()?,"error_message"=>&error
            );
            changed |= view
                .call_method("upsert_agent", (&agent,), Some(&args))?
                .is_truthy()?;
            if (status.eq("failed")? || status.eq("crashed")?) && error.is_truthy()? {
                if !noted.contains(&agent)? {
                    noted.call_method1("add", (&agent,))?;
                    view.call_method1("record_agent_error", (agent, error))?;
                    changed = true;
                }
            } else {
                noted.call_method1("discard", (agent,))?;
            }
        }
        changed |= view.call_method0("flush_user_instruction")?.is_truthy()?;
        changed |= display_scan_status(slf.as_any(), parents, statuses, &errors)?;
        Ok(changed)
    }
    fn _runtime_sync_fingerprint<'p>(slf: &Bound<'p, Self>) -> PyResult<Obj<'p>> {
        let py = slf.py();
        let report = slf.getattr("report_state")?;
        let usage = display::usage(&report)?;
        let rows = PyList::empty(py);
        if !report.is_none() {
            let count = runtime(py)?.getattr("_revision_count")?;
            for (i, row) in report
                .getattr("vulnerability_reports")?
                .try_iter()?
                .enumerate()
            {
                let row = row?;
                if row.is_instance_of::<PyDict>() {
                    rows.append((row.call_method1("get", ("id", i))?, count.call1((row,))?))?;
                } else {
                    rows.append(i)?;
                }
            }
        }
        let fields = kw!(py,"scan_state"=>slf.getattr("controller")?.getattr("scan_state")?,"usage"=>usage,"vulnerabilities"=>rows);
        let options =
            kw!(py,"default"=>py.get_type::<PyString>(),"sort_keys"=>true,"separators"=>(",",":"));
        py.import("json")?
            .call_method("dumps", (fields,), Some(&options))
    }
}

#[test]
fn root_error_recovery_and_report_completion() -> PyResult<()> {
    Python::attach(|py| {
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let owner = ns.call0()?;
        let controller = ns.call0()?;
        controller.setattr("scan_state", "running")?;
        owner.setattr("controller", &controller)?;
        owner.setattr("report_state", py.None())?;
        let parents = kw!(py, "child" => "root", "root" => py.None());
        let statuses = kw!(py, "child" => "running", "root" => "crashed");
        let errors = kw!(py, "root" => "problem");
        let refresh = || display_scan_status(&owner, &parents, &statuses, &errors);
        assert!(refresh()?);
        assert!(controller.getattr("error")?.eq("problem")?);
        assert!(!refresh()?);
        statuses.set_item("root", "waiting")?;
        assert!(refresh()?);
        assert!(controller.getattr("error")?.is_none());
        statuses.set_item("root", "completed")?;
        assert!(refresh()?);
        assert!(controller.getattr("scan_state")?.eq("failed")?);
        let report = ns.call0()?;
        report.setattr("run_record", kw!(py, "status" => "completed"))?;
        owner.setattr("report_state", report)?;
        assert!(!refresh()?);
        controller.setattr("scan_state", "running")?;
        assert!(refresh()?);
        assert!(controller.getattr("scan_state")?.eq("completed")?);
        Ok(())
    })
}

#[test]
fn history_labels_match_recorded_timeout_and_actor() -> PyResult<()> {
    Python::attach(|py| {
        let ns = py.import("types")?.getattr("SimpleNamespace")?;
        let owner = ns.call0()?;
        let coord = ns.call0()?;
        owner.setattr("coordinator", &coord)?;
        coord.setattr("action_approvals", py.None())?;
        let event = kw!(py,"decision"=>"timed_out");
        let label = || approval_label(&owner, &event, "resolved");
        assert_eq!(label()?, "Blocked: no answer within 5 minutes");
        let settings = ns.call0()?;
        settings.setattr("timeout_seconds", 90)?;
        settings.setattr("on_timeout", "allow")?;
        let guard = ns.call0()?;
        guard.setattr("settings", settings)?;
        coord.setattr("action_approvals", guard)?;
        assert_eq!(label()?, "Allowed: no answer within 1.5 minutes");
        event.set_item("decision", "denied")?;
        assert_eq!(label()?, "Denied by a person");
        event.set_item("decided_by", "terminal")?;
        assert_eq!(label()?, "Denied by you");
        Ok(())
    })
}
