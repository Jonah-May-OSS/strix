//! Terminal status, report diagnostics and cost reconciliation. The caller
//! retains ownership of exception propagation and of the logging context.
use super::*;
use pyo3::types::{PyDict, PySlice};

fn runner(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.core.runner")
}

/// Keep the two snapshot locations together with the logging teardown
/// callback. All calls run in the caller's original contextvars context.
#[pyclass(module = "strix.runtime.status", frozen, get_all)]
pub(super) struct RunRecords {
    scan_id: String,
    state_dir: Py<PyAny>,
    snapshot_path: Py<PyAny>,
    database: Py<PyAny>,
    has_snapshot: bool,
    teardown_logging: Py<PyAny>,
}

#[pymethods]
impl RunRecords {
    #[new]
    #[pyo3(signature=(scan_id,image,max_turns,interactive))]
    fn new(
        py: Python<'_>,
        scan_id: Option<String>,
        image: &str,
        max_turns: &Obj<'_>,
        interactive: bool,
    ) -> PyResult<Self> {
        let api = runner(py)?;
        let scan_id = match scan_id {
            Some(id) => id,
            None => {
                let id = api.getattr("uuid")?.call_method0("uuid4")?.getattr("hex")?;
                format!("scan-{}", id.get_item(PySlice::new(py, 0, 8, 1))?)
            }
        };
        let opts = PyDict::new(py);
        opts.set_item("parents", true)?;
        opts.set_item("exist_ok", true)?;
        let dir = api.call_method1("run_dir_for", (&scan_id,))?;
        dir.call_method("mkdir", (), Some(&opts))?;
        let state_dir = api.call_method1("runtime_state_dir", (&dir,))?;
        state_dir.call_method("mkdir", (), Some(&opts))?;
        let teardown_logging = api.call_method1("setup_scan_logging", (&dir,))?;
        api.call_method1("set_scan_id", (&scan_id,))?;
        let snapshot_path = state_dir.call_method1("__truediv__", ("agents.json",))?;
        let database = state_dir.call_method1("__truediv__", ("agents.db",))?;
        let has_snapshot = snapshot_path.call_method0("exists")?.is_truthy()?;
        api.getattr("logger")?.call_method1(
            "info",
            (
                "%s Strix scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
                if has_snapshot { "Resuming" } else { "Starting" },
                &scan_id,
                image,
                max_turns,
                interactive,
                dir,
            ),
        )?;
        Ok(Self {
            scan_id,
            state_dir: state_dir.unbind(),
            snapshot_path: snapshot_path.unbind(),
            database: database.unbind(),
            has_snapshot,
            teardown_logging: teardown_logging.unbind(),
        })
    }

    fn read_snapshot<'p>(&self, py: Python<'p>) -> PyResult<Obj<'p>> {
        use pyo3::exceptions::{PyOSError, PyRuntimeError};
        let json = py.import("json")?;
        let opts = PyDict::new(py);
        opts.set_item("encoding", "utf-8")?;
        let read = self
            .snapshot_path
            .bind(py)
            .call_method("read_text", (), Some(&opts))
            .and_then(|data| json.call_method1("loads", (data,)));
        let snap = match read {
            Err(e)
                if e.is_instance_of::<PyOSError>(py)
                    || e.is_instance(py, &json.getattr("JSONDecodeError")?) =>
            {
                let error = PyRuntimeError::new_err(format!(
                    "Cannot resume scan {}: agents.json is unreadable: {}",
                    self.scan_id,
                    e.value(py)
                ));
                error.set_cause(py, Some(e));
                return Err(error);
            }
            other => other?,
        };
        let db = self.database.bind(py);
        if !db.call_method0("exists")?.is_truthy()? {
            return Err(PyRuntimeError::new_err(format!(
                "Cannot resume scan {}: missing SDK session database at {db}",
                self.scan_id
            )));
        }
        Ok(snap)
    }
}

#[pyfunction]
pub(super) fn review_guard<'p>(
    settings: &Obj<'p>,
    event_sink: &Obj<'p>,
    model: &str,
    interactive: bool,
) -> PyResult<Obj<'p>> {
    let py = settings.py();
    let api = runner(py)?;
    let opts = PyDict::new(py);
    opts.set_item("event_sink", event_sink)?;
    opts.set_item("default_model", model)?;
    let guard = api.call_method("ActionApprovalGuard", (settings,), Some(&opts))?;
    let policy = guard.getattr("settings")?;
    if policy.getattr("enabled")?.is_truthy()? && policy.getattr("mode")?.eq("ask")? && !interactive
    {
        api.getattr("logger")?.call_method1(
            "warning",
            (
                concat!(
                    "Action approvals are in ask mode but this scan is non-interactive; ",
                    "approvals will be decided by the timeout policy (%s)."
                ),
                policy.getattr("on_timeout")?,
            ),
        )?;
    }
    Ok(guard)
}

#[pyfunction]
pub(super) fn log_missing_report(
    logger: &Obj<'_>,
    scan_id: &str,
    result: &Obj<'_>,
) -> PyResult<()> {
    let py = logger.py();
    let output = py
        .import("builtins")?
        .call_method1("getattr", (result, "final_output", py.None()))?;
    let preview = output.str()?.get_item(PySlice::new(py, 0, 300, 1))?;
    logger.call_method1(
        "error",
        (
            concat!(
                "Scan %s ended without calling finish_scan. The agent ",
                "emitted a text-only turn instead of a lifecycle tool call, ",
                "so no executive report was written. Final output (first ",
                "300 chars): %r"
            ),
            scan_id,
            preview,
        ),
    )?;
    Ok(())
}

/// A stopped or failed run records a final status. An operator interrupt
/// preserves the last running state. A secondary persistence error must
/// never obscure the primary cause.
#[pyfunction(signature=(coordinator,root_id,scan_id,exc))]
pub(super) async fn record_exit(
    coordinator: Py<PyAny>,
    root_id: Option<String>,
    scan_id: String,
    exc: Py<PyAny>,
) -> PyResult<()> {
    let status = Python::attach(|py| -> PyResult<_> {
        let api = runner(py)?;
        let logger = api.getattr("logger")?;
        let exc = exc.bind(py);
        if exc.is_instance(&api.getattr("BudgetExceededError")?)? {
            logger.call_method1("info", ("Scan %s stopped: %s", &scan_id, exc))?;
            api.call_method1("_note_exit_reason", ("budget_exceeded",))?;
            Ok("stopped")
        } else if exc.is_instance(&api.getattr("RateLimitError")?)? {
            logger.call_method1(
                "warning",
                (
                    concat!(
                        "Scan %s stopped: persistent rate limit from the LLM provider (%s). ",
                        "Resume with 'strix --resume %s' once the limit clears."
                    ),
                    &scan_id,
                    exc,
                    &scan_id,
                ),
            )?;
            api.call_method1("_note_exit_reason", ("rate_limited",))?;
            Ok("stopped")
        } else if exc.is_instance_of::<pyo3::exceptions::PyKeyboardInterrupt>()
            || exc.is_instance(&py.import("asyncio")?.getattr("CancelledError")?)?
        {
            logger.call_method1("info", ("Scan %s interrupted by the user", &scan_id))?;
            Ok("running")
        } else {
            let kw = PyDict::new(py);
            kw.set_item("exc_info", exc)?;
            logger.call_method("exception", ("Strix scan %s failed", &scan_id), Some(&kw))?;
            Ok("failed")
        }
    })?;
    if let Some(id) = root_id {
        cleanup::settle(Python::attach(|py| {
            coordinator.call_method1(py, "set_status", (id, status))
        }))
        .await?;
    }
    Ok(())
}

/// Re-evaluate the persisted spend against the current limit. The pause
/// policy checks the limit before each request, so a stale budget pause
/// must not replace an independent operator hold.
#[pyfunction(signature=(coordinator,report,max_budget_usd,interactive,budget_policy))]
pub(super) async fn reconcile_budget(
    coordinator: Py<PyAny>,
    report: Py<PyAny>,
    max_budget_usd: Option<f64>,
    interactive: bool,
    budget_policy: String,
) -> PyResult<()> {
    let update = Python::attach(|py| -> PyResult<_> {
        if report.is_none(py) {
            return Ok(None);
        }
        let opts = PyDict::new(py);
        opts.set_item("interactive", interactive)?;
        opts.set_item("budget_policy", &budget_policy)?;
        let cost = report.call_method0(py, "get_total_llm_cost")?;
        let (stopped, reserved): (bool, bool) = runner(py)?
            .call_method(
                "recomputed_budget_flags",
                (cost, max_budget_usd),
                Some(&opts),
            )?
            .extract()?;
        let owner = coordinator.bind(py);
        let flags = PyDict::new(py);
        flags.set_item("budget_stopped", stopped)?;
        flags.set_item("reserve_stopped", reserved)?;
        flags.set_item(
            "budget_paused",
            interactive
                && budget_policy != "pause"
                && owner.getattr("budget_paused")?.is_truthy()?,
        )?;
        Ok(Some(
            owner
                .call_method("reset_budget_stops", (), Some(&flags))?
                .unbind(),
        ))
    })?;
    if let Some(update) = update {
        await_sdk::wait(update).await?;
    }
    Ok(())
}

#[test]
fn missing_report_preview_counts_unicode_characters() -> PyResult<()> {
    Python::attach(|py| {
        let logger = py.import("unittest.mock")?.getattr("Mock")?.call0()?;
        let result = py.import("types")?.getattr("SimpleNamespace")?.call0()?;
        result.setattr("final_output", format!("{}hidden", "界".repeat(300)))?;
        log_missing_report(&logger, "sample", &result)?;
        let args = logger
            .getattr("error")?
            .getattr("call_args")?
            .getattr("args")?;
        assert!(args.get_item(2)?.eq("界".repeat(300))?);
        Ok(())
    })
}

#[test]
fn snapshot_validates_json_and_database_separately() -> PyResult<()> {
    Python::attach(|py| {
        let temp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let root = py
            .import("pathlib")?
            .call_method1("Path", (temp.getattr("name")?,))?;
        let db = root.call_method1("joinpath", ("agents.db",))?;
        let snap = root.call_method1("joinpath", ("agents.json",))?;
        let files = RunRecords {
            scan_id: "sample".into(),
            state_dir: root.unbind(),
            snapshot_path: snap.clone().unbind(),
            database: db.clone().unbind(),
            has_snapshot: true,
            teardown_logging: py.None(),
        };
        let missing = files.read_snapshot(py).unwrap_err();
        assert!(missing
            .cause(py)
            .unwrap()
            .is_instance_of::<pyo3::exceptions::PyOSError>(py));
        snap.call_method1("write_text", ("{",))?;
        assert!(files
            .read_snapshot(py)
            .unwrap_err()
            .cause(py)
            .unwrap()
            .is_instance(py, &py.import("json")?.getattr("JSONDecodeError")?));
        snap.call_method1("write_text", ("{}",))?;
        assert!(files
            .read_snapshot(py)
            .unwrap_err()
            .to_string()
            .contains("missing SDK session database"));
        db.call_method0("touch")?;
        assert!(files.read_snapshot(py)?.eq(PyDict::new(py))?);
        temp.call_method0("cleanup")?;
        Ok(())
    })
}
