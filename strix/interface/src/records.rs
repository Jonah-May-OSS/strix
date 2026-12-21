//! Report lifecycle and local configuration diagnostics. Never include the
//! credential or header value in a validation error.
use crate::api::*;

fn check_value(label: &str, value: &Obj<'_>) -> PyResult<()> {
    if value.call_method0("isascii")?.is_truthy()? {
        return Ok(());
    }
    let py = value.py();
    for (i, item) in value.try_iter()?.enumerate() {
        let ch = item?;
        let point = py
            .import("builtins")?
            .call_method1("ord", (&ch,))?
            .extract::<u32>()?;
        if point > 127 {
            let name = py
                .import("unicodedata")?
                .call_method1("name", (ch, "unnamed character"))?;
            return Err(PyValueError::new_err(format!(
                "{label} contains a character that cannot be sent in an HTTP header: \
                U+{point:04X} ({name}) at position {} of {}. Re-enter the value without it.",
                i + 1,
                value.len()?
            )));
        }
    }
    Ok(())
}

fn check_profile(profile: &Obj<'_>, prefix: &str) -> PyResult<()> {
    let model = profile.getattr("model")?;
    let mut key = profile.getattr("api_key")?;
    if !prefix.is_empty() && key.is_truthy()? {
        key = key.call_method0("strip")?;
    }
    if key.is_truthy()?
        && !profile
            .py()
            .import("strix.config.codex")?
            .call_method1("subscription_model", (model,))?
            .is_truthy()?
    {
        check_value(&format!("{prefix}LLM_API_KEY"), &key)?;
    }
    let headers = profile.getattr("extra_headers")?;
    if headers.is_truthy()? {
        for pair in headers.call_method0("items")?.try_iter()? {
            let pair = pair?;
            let header = pair.get_item(0)?;
            let name = header.repr()?;
            check_value(
                &format!("{prefix}LLM_EXTRA_HEADERS header name {name}"),
                &header,
            )?;
            check_value(
                &format!("{prefix}LLM_EXTRA_HEADERS value for {name}"),
                &pair.get_item(1)?,
            )?;
        }
    }
    Ok(())
}

#[pyfunction]
fn check_header_safe_credentials(settings: &Obj<'_>) -> PyResult<()> {
    check_profile(&settings.getattr("llm")?, "")?;
    let dedupe = settings.getattr("dedupe")?;
    if dedupe.getattr("model")?.is_truthy()? {
        check_profile(&dedupe, "DEDUPE_")?;
    }
    Ok(())
}

fn model_info<'p>(py: Python<'p>) -> PyResult<(Obj<'p>, Obj<'p>)> {
    let model = py
        .import("strix.interface.scan_setup")?
        .call_method0("load_settings")?
        .getattr("llm")?
        .getattr("model")?;
    let mode = py
        .import("strix.config.codex")?
        .call_method1("auth_mode", (&model,))?;
    Ok((model, mode))
}

#[pyfunction]
fn telemetry_start(args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let (model, mode) = model_info(py)?;
    let opts = PyDict::new(py);
    opts.set_item("model", model)?;
    opts.set_item("auth_mode", mode)?;
    opts.set_item("scan_mode", args.getattr("scan_mode")?)?;
    opts.set_item(
        "is_whitebox",
        py.import("strix.interface.utils")?
            .call_method1("is_whitebox_scan", (args.getattr("targets_info")?,))?,
    )?;
    opts.set_item(
        "interactive",
        !args.getattr("non_interactive")?.is_truthy()?,
    )?;
    opts.set_item(
        "has_instructions",
        args.getattr("instruction")?.is_truthy()?,
    )?;
    let telemetry = py.import("strix.telemetry")?;
    for name in ["posthog", "scarf"] {
        telemetry
            .getattr(name)?
            .call_method("start", (), Some(&opts))?;
    }
    Ok(())
}

// Select fields explicitly. Passing vars(args) would forward unrelated options
// and potentially sensitive settings to the report process.
fn run_fields<'p>(args: &Obj<'p>) -> PyResult<Map<'p>> {
    let fields = PyDict::new(args.py());
    for key in [
        "targets_info",
        "scan_mode",
        "instruction",
        "user_instruction",
        "non_interactive",
        "local_sources",
        "workspace_files",
        "workspace_mount",
        "diff_scope",
        "scope_mode",
        "diff_base",
    ] {
        if args.hasattr(key)? {
            fields.set_item(key, args.getattr(key)?)?;
        }
    }
    Ok(fields)
}

#[pyfunction]
fn _persist_run_record(args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let writer = py.import("strix.report.writer")?;
    let name = args.getattr("run_name")?;
    let dir = py
        .import("strix.interface.scan_setup")?
        .call_method1("run_dir_for", (&name,))?;
    writer.call_method1(
        "prepare_run_record",
        (dir, name, model_info(py)?.1, run_fields(args)?),
    )?;
    Ok(())
}

#[pyfunction]
fn finish_report(py: Python<'_>, exit_reason: &str) -> PyResult<()> {
    let state = py
        .import("strix.report.state")?
        .call_method0("get_global_report_state")?;
    if !state.is_truthy()? {
        return Ok(());
    }
    let status = match exit_reason {
        "interrupted" => "interrupted",
        "error" => "failed",
        _ => "stopped",
    };
    state.call_method("cleanup", (), Some(&kw!(py,"status"=>status)))?;
    let main = py.import("strix.interface.main")?;
    for name in ["posthog", "scarf"] {
        let opts = kw!(py,"exit_reason"=>exit_reason);
        if let Err(e) = main
            .getattr(name)?
            .call_method("end", (&state,), Some(&opts))
        {
            if e.is_instance_of::<PyKeyboardInterrupt>(py) || e.is_instance_of::<PyException>(py) {
                break;
            }
            return Err(e);
        }
    }
    Ok(())
}

#[pyfunction]
fn show_results(args: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let main = py.import("strix.interface.main")?;
    let name = args.getattr("run_name")?;
    if !name.is_truthy()? {
        main.call_method1("notify_update", (main.call_method0("Console")?,))?;
        return Ok(());
    }
    let path = main.call_method1("run_dir_for", (name,))?;
    main.call_method1("display_completion_message", (args, path))?;
    if args.getattr("non_interactive")?.is_truthy()? {
        let state = py
            .import("strix.report.state")?
            .call_method0("get_global_report_state")?;
        if state.is_truthy()?
            && main
                .call_method1(
                    "findings_fail_build",
                    (
                        state.getattr("vulnerability_reports")?,
                        args.getattr("fail_on")?,
                    ),
                )?
                .is_truthy()?
        {
            return Err(PySystemExit::new_err(2));
        }
    }
    Ok(())
}

/// Capture the terminal outcome even when reporting an interface error
/// itself raises. Only Ctrl-C is consumed. Other exceptions propagate.
#[pyclass(module = "strix.interface.display", frozen)]
struct ReportLifetime {
    cli: Py<PyAny>,
    headless: bool,
}

#[pymethods]
impl ReportLifetime {
    #[new]
    fn new(cli: Py<PyAny>, headless: bool) -> Self {
        Self { cli, headless }
    }

    fn __enter__(&self) {}

    fn __exit__(&self, _kind: &Obj<'_>, error: &Obj<'_>, _traceback: &Obj<'_>) -> PyResult<bool> {
        let py = error.py();
        let cli = self.cli.bind(py);
        let (reason, propagate) = if error.is_none() {
            (
                if self.headless {
                    "agent_stopped"
                } else {
                    "user_exit"
                },
                Ok(false),
            )
        } else if error.is_instance_of::<PyKeyboardInterrupt>() {
            ("interrupted", Ok(true))
        } else if error.is_instance_of::<PyException>() {
            ("error", interface_failure(cli, error))
        } else {
            ("user_exit", Ok(false))
        };
        cli.getattr("display")?
            .call_method1("finish_report", (reason,))?;
        propagate
    }
}

fn interface_failure(cli: &Obj<'_>, error: &Obj<'_>) -> PyResult<bool> {
    let (code, title, message) =
        if error.is_instance(&cli.getattr("InteractiveSetupUnavailableError")?)? {
            (
                "interactive_setup_unavailable",
                "INTERACTIVE SETUP UNAVAILABLE",
                text(error)?,
            )
        } else if error.is_instance(&cli.getattr("InteractiveInterfaceExitedError")?)? {
            (
                "interactive_interface_exited",
                "INTERACTIVE INTERFACE STOPPED",
                format!("{error}.\n{}", cli.getattr("HEADLESS_HINT")?),
            )
        } else {
            cli.call_method1("report_error", ("unhandled_exception", error))?;
            return Ok(false);
        };
    cli.call_method1("report_error", (code, error))?;
    cli.call_method1("_print_error_panel", (title, message))?;
    Err(PySystemExit::new_err(1))
}

/// Both interfaces report preparation errors. The setup screen can recover
/// in place, whereas the console exits on invalid configuration.
#[pyclass(module = "strix.interface.display", frozen)]
struct PreparationDiagnostics {
    host: Py<PyDict>,
    terminal: bool,
}

#[pymethods]
impl PreparationDiagnostics {
    #[new]
    #[pyo3(signature=(host, *, terminal))]
    fn new(host: Py<PyDict>, terminal: bool) -> Self {
        Self { host, terminal }
    }

    fn __enter__(&self) {}

    fn __exit__(&self, _kind: &Obj<'_>, error: &Obj<'_>, _trace: &Obj<'_>) -> PyResult<()> {
        if !error.is_instance_of::<PyException>()
            || (!self.terminal && !error.is_instance_of::<PyValueError>())
        {
            return Ok(());
        }
        let host = self.host.bind(error.py()).as_any();
        host.get_item("report_error")?
            .call1(("scan_preparation_failed", error))?;
        if self.terminal {
            return Ok(());
        }
        host.get_item("_print_error_panel")?
            .call1(("SCAN PREPARATION FAILED", error.str()?))?;
        Err(PySystemExit::new_err(1))
    }
}

#[pyfunction]
fn check_model_startup(cli: &Obj<'_>) -> PyResult<()> {
    let py = cli.py();
    cli.call_method1("set_scan_phase", ("preflight",))?;
    match py
        .import("asyncio")?
        .call_method1("run", (cli.call_method0("warm_up_llm")?,))
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_instance(py, &cli.getattr("ModelConnectionError")?) => {
            cli.call_method1("report_error", ("model_connection_failed", e.value(py)))?;
            cli.call_method1("_print_model_connection_error", (e.value(py),))?;
            Err(PySystemExit::new_err(1))
        }
        Err(e) => Err(e),
    }
}
pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<PreparationDiagnostics>()?;
    m.add_class::<ReportLifetime>()?;
    m.add_class::<ReportOutput>()?;
    m.add_function(wrap_pyfunction!(check_model_startup, m)?)?;
    export!(
        m,
        check_header_safe_credentials,
        telemetry_start,
        _persist_run_record,
        finish_report,
        show_results,
        report_config,
        open_cli_report,
        _resolve_sandbox_image,
        open_report,
        print_summary,
        finish_refresh,
        log_run_start
    )
}

#[test]
fn report_fields_do_not_include_unrelated_settings() -> PyResult<()> {
    Python::attach(|py| {
        let args = py.import("types")?.call_method0("SimpleNamespace")?;
        args.setattr("api_key", "private")?;
        args.setattr("instruction", py.None())?;
        let fields = run_fields(&args)?;
        assert!(fields.contains("instruction")?);
        assert_eq!(fields.len(), 1);
        Ok(())
    })
}

#[test]
fn unicode_diagnostic_redacts_values() -> PyResult<()> {
    Python::attach(|py| {
        let value = PyString::new(py, "private\u{200b}");
        let error = check_value("setting", &value).unwrap_err().to_string();
        assert!(error.contains("U+200B") && error.contains("position 8 of 8"));
        assert!(!error.contains("private"));
        Ok(())
    })
}

#[pyfunction]
fn interrupted(state: &Obj<'_>, _signum: &Obj<'_>, _frame: &Obj<'_>) -> PyResult<()> {
    state.call_method(
        "cleanup",
        (),
        Some(&kw!(state.py(),"status"=>"interrupted")),
    )?;
    Err(PySystemExit::new_err(1))
}

/// Rich must finish restoring the terminal before either the summary or the
/// failure message is printed. Never consume exceptions or cancellation.
#[pyclass(module = "strix.interface.display", frozen)]
struct ReportOutput {
    console: Py<PyAny>,
    state: Py<PyAny>,
}

#[pymethods]
impl ReportOutput {
    #[new]
    fn new(console: Py<PyAny>, state: Py<PyAny>) -> Self {
        Self { console, state }
    }
    fn __enter__(&self) {}
    fn __exit__(&self, _kind: &Obj<'_>, error: &Obj<'_>, _trace: &Obj<'_>) -> PyResult<()> {
        let py = error.py();
        let console = self.console.bind(py);
        if error.is_none() {
            py.import("strix.interface.cli")?
                .call_method1("print_summary", (console, self.state.bind(py)))?;
        } else if error.is_instance_of::<PyException>() {
            console.call_method1(
                "print",
                (format!(
                    "[bold red]Error during penetration test:[/] {}",
                    error.str()?
                ),),
            )?;
        }
        Ok(())
    }
}

#[pyfunction]
fn _resolve_sandbox_image(py: Python<'_>) -> PyResult<Obj<'_>> {
    let image = py
        .import("strix.interface.cli")?
        .call_method0("load_settings")?
        .getattr("runtime")?
        .getattr("image")?;
    if !image.is_truthy()? {
        return Err(pyo3::exceptions::PyRuntimeError::new_err(
            "strix_image is not configured. Set it in ~/.strix/cli-config.json.",
        ));
    }
    Ok(image)
}

/// The startup banner and the on-disk report use the same console. Keep
/// callback lookup on the host so embedded applications can supply a sink.
#[pyfunction]
fn open_cli_report<'p>(args: &Obj<'p>) -> PyResult<(Obj<'p>, Obj<'p>, Obj<'p>)> {
    let cli = args.py().import("strix.interface.cli")?;
    let console = cli.call_method0("Console")?;
    cli.call_method1("display_startup", (&console, args))?;
    let config = cli.call_method1("report_config", (args,))?;
    let state = cli.call_method1(
        "open_report",
        (&console, args.getattr("run_name")?, &config),
    )?;
    Ok((console, config, state))
}

#[pyfunction(pass_module)]
fn open_report<'p>(
    module: &Module<'p>,
    console: &Obj<'p>,
    name: &Obj<'p>,
    config: &Obj<'p>,
) -> PyResult<Obj<'p>> {
    let py = module.py();
    let cli = py.import("strix.interface.cli")?;
    let state = cli.call_method1("ReportState", (name,))?;
    state.call_method0("hydrate_from_run_dir")?;
    state.call_method1("set_scan_config", (config,))?;
    state.call_method0("save_run_data")?;

    let bind = py.import("functools")?.getattr("partial")?;
    let display = cli.getattr("display_finding")?;
    for (callback, flag) in [
        ("vulnerability_found_callback", None),
        ("vulnerability_updated_callback", Some("updated")),
        ("vulnerability_deleted_callback", Some("withdrawn")),
    ] {
        let opts = PyDict::new(py);
        if let Some(flag) = flag {
            opts.set_item(flag, true)?;
        }
        state.setattr(callback, bind.call((&display, console), Some(&opts))?)?;
    }
    cli.getattr("atexit")?
        .call_method1("register", (state.getattr("cleanup")?,))?;
    let signal = cli.getattr("signal")?;
    let handler = bind.call1((wrap_pyfunction!(interrupted, module)?, &state))?;
    for key in ["SIGINT", "SIGTERM", "SIGHUP"] {
        if signal.hasattr(key)? {
            signal.call_method1("signal", (signal.getattr(key)?, &handler))?;
        }
    }
    cli.call_method1("set_global_report_state", (&state,))?;
    Ok(state)
}

/// Log counts only. Never render target strings or instructions here.
#[pyfunction]
fn log_run_start(args: &Obj<'_>, scan_config: &Map<'_>) -> PyResult<()> {
    let targets = get(scan_config, "targets")?;
    let count = if targets.is_truthy()? {
        targets.len()?
    } else {
        0
    };
    args.py()
        .import("strix.interface.cli")?
        .getattr("logger")?
        .call_method1(
            "info",
            (
                "CLI launching scan: run_name=%s targets=%d interactive=%s",
                args.getattr("run_name")?,
                count,
                attr(args, "interactive")?.is_truthy()?,
            ),
        )?;
    Ok(())
}

/// Stop Rich updates before cleanup. An ordinary cleanup failure must not
/// mask the original error, while cancellation must still propagate.
#[pyfunction]
async fn finish_refresh(updates: Py<PyAny>, run_name: Py<PyAny>) -> PyResult<()> {
    Python::attach(|py| updates.call_method0(py, "stop"))?;
    let cleanup = async {
        let op = Python::attach(|py| {
            py.import("strix.interface.cli")?
                .getattr("session_manager")?
                .call_method1("cleanup", (run_name,))
                .map(Bound::unbind)
        })?;
        crate::await_sdk::wait(op).await
    }
    .await;
    if let Err(err) = cleanup {
        if !Python::attach(|py| err.is_instance_of::<PyException>(py)) {
            return Err(err);
        }
    }
    Ok(())
}

#[pyfunction]
fn print_summary(console: &Obj<'_>, state: &Obj<'_>) -> PyResult<()> {
    let summary = state.getattr("final_scan_result")?;
    if summary.is_truthy()? {
        console.call_method0("print")?;
        let panel = console
            .py()
            .import("strix.interface.cli")?
            .call_method1("summary_panel", (summary,))?;
        console.call_method1("print", (panel,))?;
        console.call_method0("print")?;
    }
    Ok(())
}

/// Keep unrelated settings out of reports. Only the TUI includes the
/// separately confirmed working directory.
#[pyfunction(signature=(args, *, tui=false))]
fn report_config<'p>(args: &Obj<'p>, tui: bool) -> PyResult<Map<'p>> {
    let py = args.py();
    let name = args.getattr("run_name")?;
    let fields = kw!(py,"scan_id"=>&name, "targets"=>args.getattr("targets_info")?);
    let read = |key: &str| {
        if tui {
            args.getattr(key)
        } else {
            attr(args, key)
        }
    };
    let default = |key: &str, value: Obj<'p>| {
        if tui {
            args.getattr(key)
        } else {
            py.import("builtins")?
                .call_method1("getattr", (args, key, value))
        }
    };
    let string = |key: &str, value: Obj<'p>| -> PyResult<()> {
        if value.is_truthy()? {
            fields.set_item(key, value)
        } else {
            fields.set_item(key, "")
        }
    };
    string("user_instructions", args.getattr("instruction")?)?;
    fields.set_item("run_name", name)?;
    fields.set_item(
        "diff_scope",
        default("diff_scope", kw!(py,"active"=>false).into_any())?,
    )?;
    fields.set_item(
        "scan_mode",
        default("scan_mode", PyString::new(py, "deep").into_any())?,
    )?;
    fields.set_item(
        "non_interactive",
        !tui && attr(args, "non_interactive")?.is_truthy()?,
    )?;
    for (key, value) in [
        ("local_sources", read("local_sources")?),
        ("workspace_files", attr(args, "workspace_files")?),
    ] {
        if value.is_truthy()? {
            fields.set_item(key, value)?
        } else {
            fields.set_item(key, PyList::empty(py))?
        }
    }
    fields.set_item(
        "scope_mode",
        default("scope_mode", PyString::new(py, "auto").into_any())?,
    )?;
    let skills = attr(args, "skills")?;
    fields.set_item(
        "skills",
        if skills.is_truthy()? {
            py.get_type::<PyList>().call1((skills,))?
        } else {
            PyList::empty(py).into_any()
        },
    )?;
    fields.set_item("diff_base", read("diff_base")?)?;
    string("resume_instruction", read("user_explicit_instruction")?)?;
    if tui {
        for key in ["workspace_mount", "workspace_subdir"] {
            string(key, attr(args, key)?)?;
        }
    }
    Ok(fields)
}

#[test]
fn report_config_preserves_defaults_and_isolates_private_fields() -> PyResult<()> {
    Python::attach(|py| {
        let args = py.import("argparse")?.call_method0("Namespace")?;
        args.setattr("run_name", "demo")?;
        args.setattr("targets_info", PyList::empty(py))?;
        args.setattr("instruction", py.None())?;
        args.setattr("skills", PyList::new(py, ["one"])?)?;
        args.setattr("workspace_mount", "private")?;
        args.setattr("api_key", "secret")?;
        let fields = report_config(&args, false)?;
        assert_eq!(fields.len(), 13);
        assert!(!fields.contains("api_key")? && !fields.contains("workspace_mount")?);
        assert!(get(&fields, "scan_mode")?.eq("deep")?);
        assert!(!get(&fields, "skills")?.is(args.getattr("skills")?));
        for key in [
            "diff_scope",
            "scan_mode",
            "scope_mode",
            "local_sources",
            "diff_base",
        ] {
            args.setattr(key, get(&fields, key)?)?;
        }
        args.setattr("user_explicit_instruction", "next")?;
        args.setattr("non_interactive", true)?;
        let tui = report_config(&args, true)?;
        assert!(get(&tui, "workspace_mount")?.eq("private")?);
        assert!(get(&tui, "resume_instruction")?.eq("next")?);
        assert!(!get(&tui, "non_interactive")?.is_truthy()?);
        Ok(())
    })
}

#[test]
fn headless_reporting_prints_only_ordinary_errors() -> PyResult<()> {
    Python::attach(|py| {
        let console = py.import("unittest.mock")?.call_method0("Mock")?;
        let output = ReportOutput::new(console.clone().unbind(), py.None());
        let cancel = py.import("asyncio")?.call_method0("CancelledError")?;
        let trace = py.None().into_bound(py);
        output.__exit__(cancel.get_type().as_any(), &cancel, &trace)?;
        console
            .getattr("print")?
            .call_method0("assert_not_called")?;
        let err = py
            .import("builtins")?
            .call_method1("ValueError", ("fixture",))?;
        output.__exit__(err.get_type().as_any(), &err, &trace)?;
        console.getattr("print")?.call_method1(
            "assert_called_once_with",
            ("[bold red]Error during penetration test:[/] fixture",),
        )?;
        Ok(())
    })
}

#[test]
fn preparation_reports_only_handled_errors_and_preserves_terminal_exception() -> PyResult<()> {
    Python::attach(|py| {
        let host = PyDict::new(py);
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let report = mock.call0()?;
        let panel = mock.call0()?;
        host.set_item("report_error", &report)?;
        host.set_item("_print_error_panel", &panel)?;
        let console = PreparationDiagnostics::new(host.clone().unbind(), false);
        let terminal = PreparationDiagnostics::new(host.unbind(), true);
        let none = py.None();
        let none = none.bind(py);
        let error = py
            .import("builtins")?
            .call_method1("RuntimeError", ("failure",))?;
        let interrupt = py.import("builtins")?.call_method0("KeyboardInterrupt")?;
        console.__exit__(none, &error, none)?;
        terminal.__exit__(none, &interrupt, none)?;
        terminal.__exit__(none, none, none)?;
        report.call_method0("assert_not_called")?;
        terminal.__exit__(none, &error, none)?;
        report.call_method1(
            "assert_called_once_with",
            ("scan_preparation_failed", &error),
        )?;
        panel.call_method0("assert_not_called")?;
        let invalid = py
            .import("builtins")?
            .call_method1("ValueError", ("bad input",))?;
        let exit = console.__exit__(none, &invalid, none).unwrap_err();
        assert!(exit.is_instance_of::<PySystemExit>(py));
        assert!(exit.value(py).getattr("code")?.eq(1)?);
        panel.call_method1(
            "assert_called_once_with",
            ("SCAN PREPARATION FAILED", "bad input"),
        )?;
        Ok(())
    })
}
