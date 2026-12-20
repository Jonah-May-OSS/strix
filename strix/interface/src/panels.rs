use crate::api::*;

const TITLE: &str = "[bold white]STRIX";
const GREEN: &str = "#22c55e";
const BLUE: &str = "#60a5fa";

fn blank(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("rich.text")?.call_method0("Text")
}
fn append(t: &Obj<'_>, s: &str, style: &str) -> PyResult<()> {
    if style.is_empty() {
        t.call_method1("append", (s,))?;
    } else {
        t.call_method1("append", (s, style))?;
    }
    Ok(())
}
fn panel<'p>(body: &Obj<'p>, title: &str, color: &str) -> PyResult<Obj<'p>> {
    let py = body.py();
    py.import("rich.panel")?.call_method(
        "Panel",
        (body,),
        Some(&kw!(py,"title"=>title,"title_align"=>"left","border_style"=>color,"padding"=>(1,2))),
    )
}
fn show(c: &Obj<'_>, t: &Obj<'_>, color: &str) -> PyResult<()> {
    say(c, "\n")?;
    c.call_method1("print", (panel(t, TITLE, color)?,))?;
    c.call_method0("print")?;
    Ok(())
}
fn heading<'p>(args: &Obj<'p>, label: &str, style: &str) -> PyResult<Obj<'p>> {
    let t = blank(args.py())?;
    append(&t, label, style)?;
    append(&t, "\n\n", "")?;
    append(&t, "Target", "dim")?;
    append(&t, "  ", "")?;
    let targets = args.getattr("targets_info")?;
    if targets.len()? == 1 {
        append(
            &t,
            &text(&targets.get_item(0)?.get_item("original")?)?,
            "bold white",
        )?;
    } else {
        append(&t, &format!("{} targets", targets.len()?), "bold white")?;
        for row in targets.try_iter()? {
            append(&t, "\n        ", "")?;
            append(&t, &text(&row?.get_item("original")?)?, "white")?;
        }
    }
    Ok(t)
}
fn output(t: &Obj<'_>, path: &str) -> PyResult<()> {
    append(t, "\n", "")?;
    append(t, "Output", "dim")?;
    append(t, "  ", "")?;
    append(t, path, BLUE)
}

#[pyfunction]
fn display_startup(console: &Obj<'_>, args: &Obj<'_>) -> PyResult<()> {
    let t = heading(args, "Penetration test initiated", "bold #22c55e")?;
    output(
        &t,
        &format!("strix_runs/{}", text(&args.getattr("run_name")?)?),
    )?;
    append(
        &t,
        "\n\nVulnerabilities will be displayed in real-time.",
        "dim",
    )?;
    show(console, &t, GREEN)
}

#[pyfunction]
fn display_completion_message(args: &Obj<'_>, results_path: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let main = py.import("strix.interface.main")?;
    let c = main.call_method0("Console")?;
    let state = py
        .import("strix.report.state")?
        .call_method0("get_global_report_state")?;
    let completed =
        state.is_truthy()? && get(&state.getattr("run_record")?, "status")?.eq("completed")?;
    let (title, color) = if completed {
        ("Penetration test completed", GREEN)
    } else {
        ("SESSION ENDED", "#eab308")
    };
    let t = heading(args, title, &format!("bold {color}"))?;
    let stats = terminal(py)?.call_method1("build_final_stats_text", (state,))?;
    if stats.getattr("plain")?.is_truthy()? {
        append(&t, "\n", "")?;
        t.call_method1("append", (stats,))?;
    }
    append(&t, "\n", "")?;
    output(&t, &text(results_path)?)?;
    let name = text(&args.getattr("run_name")?)?;
    append(&t, "\n\n", "")?;
    append(&t, "View", "dim")?;
    append(&t, "    ", "")?;
    append(&t, &format!("strix view {name}"), GREEN)?;
    if !completed {
        append(&t, "\n\n", "")?;
        append(&t, "Resume", "dim")?;
        append(&t, "  ", "")?;
        append(&t, &format!("strix --resume {name}"), GREEN)?;
    }
    show(&c, &t, color)?;
    say(&c,"[#60a5fa]strix.ai[/]  [dim]·[/]  [#60a5fa]docs.strix.ai[/]  [dim]·[/]  [#60a5fa]discord.gg/strix-ai[/]")?;
    let interactive = !args.getattr("non_interactive")?.is_truthy()?;
    if interactive {
        say(&c,"[dim]Run a pentest in Strix Cloud[/]  [#60a5fa]app.strix.ai[/]  [dim]·[/]  [dim]Enterprise[/]  [#60a5fa]strix.ai/demo[/]")?;
    }
    c.call_method0("print")?;
    if interactive {
        main.call_method1("notify_update", (c,))?;
    }
    Ok(())
}

#[pyfunction(signature=(console, report, *, updated=false, withdrawn=false))]
fn display_finding(
    console: &Obj<'_>,
    report: &Obj<'_>,
    updated: bool,
    withdrawn: bool,
) -> PyResult<()> {
    let py = console.py();
    let id = report
        .call_method1("get", ("id", "unknown"))?
        .str()?
        .call_method0("upper")?;
    let (t, title, color) = if withdrawn {
        let t = blank(py)?;
        let deletion = get(report, "deletion")?
            .cast_into::<PyDict>()
            .unwrap_or_else(|_| PyDict::new(py));
        let mut by = field(&deletion, "agent_name")?;
        if by.is_empty() {
            by = field(&deletion, "agent_id")?;
        }
        if by.is_empty() {
            by = "agent".into();
        }
        append(&t, "Withdrawn: ", "bold")?;
        append(
            &t,
            &format!("{}\n\n", report.call_method1("get", ("title", ""))?),
            "",
        )?;
        append(&t, &format!("Deleted by {by}. "), "dim")?;
        append(&t, &field(&deletion, "reason")?, "")?;
        (t, format!("[bold yellow]{id} (withdrawn)"), "yellow")
    } else {
        let suffix = if updated { " (updated)" } else { "" };
        (
            terminal(py)?.call_method1("format_vulnerability_report", (report,))?,
            format!("[bold red]{id}{suffix}"),
            "red",
        )
    };
    console.call_method1("print", (panel(&t, &title, color)?,))?;
    console.call_method0("print")?;
    Ok(())
}

#[pyfunction]
fn summary_panel<'p>(result: &Obj<'p>) -> PyResult<Obj<'p>> {
    let t = blank(result.py())?;
    append(&t, "Penetration test summary", "bold #60a5fa")?;
    append(&t, "\n\n", "")?;
    t.call_method1("append", (result,))?;
    panel(&t, TITLE, BLUE)
}

#[pyfunction]
fn live_status<'p>(
    coordinator: &Obj<'p>,
    report_state: &Obj<'p>,
    phase: &str,
    pause_notice: &str,
) -> PyResult<Obj<'p>> {
    let py = coordinator.py();
    let t = blank(py)?;
    if coordinator.getattr("pause_reason")?.is_none() {
        append(&t, "Penetration test in progress", "bold #22c55e")?;
    } else {
        append(
            &t,
            "Paused: the LLM provider account is out of quota or credits",
            "bold #f59e0b",
        )?;
        append(&t, "\n\n", "")?;
        let detail = coordinator.getattr("pause_detail")?;
        if detail.is_truthy()? {
            append(
                &t,
                &text(&detail)?.chars().take(300).collect::<String>(),
                "dim",
            )?;
            append(&t, "\n\n", "")?;
        }
        append(&t, pause_notice, "dim")?;
    }
    append(&t, "\n\n", "")?;
    let stats = terminal(py)?.call_method(
        "build_live_stats_text",
        (report_state,),
        Some(&kw!(py,"startup_phase"=>phase)),
    )?;
    if stats.is_truthy()? {
        t.call_method1("append", (stats,))?;
    }
    panel(&t, TITLE, GREEN)
}

#[pyfunction]
fn _exception_messages<'p>(exc: &Obj<'p>) -> PyResult<Bound<'p, pyo3::types::PyTuple>> {
    let mut stack = vec![exc.clone()];
    let mut seen = std::collections::HashSet::new();
    let mut messages = Vec::new();
    while let Some(e) = stack.pop() {
        if !seen.insert(e.as_ptr()) {
            continue;
        }
        messages.push(text(&e)?);
        for name in ["__cause__", "__context__"] {
            let inner = e.getattr(name)?;
            if !inner.is_none() {
                stack.push(inner);
            }
        }
    }
    pyo3::types::PyTuple::new(exc.py(), messages)
}

#[pyfunction]
fn _subscription_error_hint(exc: &Obj<'_>) -> PyResult<Option<&'static str>> {
    let py = exc.py();
    let model = py
        .import("strix.interface.main")?
        .call_method0("load_settings")?
        .getattr("llm")?
        .getattr("model")?;
    if !py
        .import("strix.config.codex")?
        .call_method1("subscription_model", (model,))?
        .is_truthy()?
    {
        return Ok(None);
    }
    let message = PyString::new(py, " ")
        .call_method1("join", (_exception_messages(exc)?,))?
        .extract::<String>()?
        .to_lowercase();
    if message.contains("not supported when using codex with a chatgpt account") {
        return Ok(Some("This model isn't available on your ChatGPT subscription. Set STRIX_LLM to a model your plan includes (e.g. chatgpt/gpt-5.4)."));
    }
    Ok(["error code: 401","http 401","unauthorized","invalid_grant"].iter().any(|s|message.contains(s)).then_some("Your ChatGPT sign-in has expired or was revoked. Sign in again:\n  strix auth login chatgpt"))
}

#[pyfunction]
fn _print_error_panel(py: Python<'_>, title: &str, message: &str) -> PyResult<()> {
    let t = blank(py)?;
    append(&t, title, "bold red")?;
    append(&t, &format!("\n\n{message}"), "white")?;
    show(&console(py)?, &t, "red")
}

#[pyfunction]
fn _print_model_connection_error(exc: &Obj<'_>) -> PyResult<()> {
    let py = exc.py();
    let t = blank(py)?;
    let color = if let Some(hint) = _subscription_error_hint(exc)? {
        append(&t, "MODEL NOT AVAILABLE ON SUBSCRIPTION", "bold yellow")?;
        append(&t, &format!("\n\n{hint}\n"), "white")?;
        append(&t, &format!("\nDetails: {exc}"), "dim white")?;
        "yellow"
    } else {
        append(&t, "LLM CONNECTION FAILED", "bold red")?;
        append(&t,"\n\nCould not establish connection to the language model.\nPlease check your configuration and try again.\n","white")?;
        append(&t, &format!("\nError: {exc}"), "dim white")?;
        "red"
    };
    show(&console(py)?, &t, color)
}

#[pyfunction]
fn _print_cli_error(py: Python<'_>, message: &str) -> PyResult<()> {
    let target = py.import("rich.console")?.call_method(
        "Console",
        (),
        Some(&kw!(py,"stderr"=>true,"soft_wrap"=>true)),
    )?;
    target.call_method(
        "print",
        (format!("strix: error: {message}"),),
        Some(&kw!(py,"markup"=>false,"highlight"=>false)),
    )?;
    Ok(())
}

/// The Live context outlives this worker. Stop refreshes before cleanup,
/// bounding the join if a terminal write is blocked.
#[pyclass(module = "strix.interface.display", frozen)]
struct RefreshWorker {
    stop: Py<PyAny>,
    worker: Py<PyAny>,
}
#[pymethods]
impl RefreshWorker {
    fn stop(&self, py: Python<'_>) -> PyResult<()> {
        self.stop.call_method0(py, "set")?;
        self.worker.call_method1(py, "join", (1,))?;
        Ok(())
    }
}

/// Text and refresh state shared between the main loop and the Rich status thread.
/// No Python references are kept here, so an expired run can be collected.
#[pyclass(module = "strix.interface.display", name = "_LiveStatus")]
struct LiveStatus {
    phase: String,
    notice: String,
}

#[pymethods]
impl LiveStatus {
    #[new]
    fn new(args: &Obj<'_>) -> PyResult<Self> {
        let executable = if attr(args, "non_interactive")?.is_truthy()? {
            "strix -n"
        } else {
            "strix"
        };
        let mut command = format!("{executable} --resume {}", args.getattr("run_name")?);
        let budget = attr(args, "max_budget_usd")?;
        if budget.is_truthy()? {
            command.push_str(&format!(" --max-budget {}", budget.repr()?));
        }
        let notice = format!(
            concat!(
                "Findings and agent progress are saved. Restore the quota, then stop this run ",
                "(Ctrl+C) and continue it with: {} (plus any MCP or skills options ",
                "this run started with). The sandbox is recreated, so files that only exist ",
                "inside it are not kept."
            ),
            command
        );
        Ok(Self {
            phase: "Starting up".into(),
            notice,
        })
    }
    fn note_phase(&mut self, phase: String) {
        self.phase = phase;
    }
    fn panel<'p>(
        slf: &Bound<'p, Self>,
        coordinator: &Obj<'p>,
        report_state: &Obj<'p>,
    ) -> PyResult<Obj<'p>> {
        // Drop the PyO3 borrow before invoking Python. Rich can release the GIL.
        let (phase, notice) = {
            let state = slf.borrow();
            (state.phase.clone(), state.notice.clone())
        };
        live_status(coordinator, report_state, &phase, &notice)
    }

    fn live<'p>(
        slf: &Bound<'p, Self>,
        console: &Obj<'p>,
        coordinator: &Obj<'p>,
        report_state: &Obj<'p>,
    ) -> PyResult<Obj<'p>> {
        let py = slf.py();
        console.call_method0("print")?;
        let options = kw!(py,"console"=>console,"refresh_per_second"=>2,"transient"=>false);
        py.import("strix.interface.cli")?.call_method(
            "Live",
            (Self::panel(slf, coordinator, report_state)?,),
            Some(&options),
        )
    }

    fn start_refresh<'p>(
        slf: &Bound<'p, Self>,
        coordinator: &Obj<'p>,
        report_state: &Obj<'p>,
        console: &Obj<'p>,
        live: &Obj<'p>,
    ) -> PyResult<RefreshWorker> {
        let py = slf.py();
        let threads = py.import("threading")?;
        let stop = threads.call_method0("Event")?;
        let args = (coordinator, report_state, console, live, &stop);
        let opts = kw!(py,"target"=>slf.getattr("refresh")?,"args"=>args,"daemon"=>true);
        let worker = threads.call_method("Thread", (), Some(&opts))?;
        worker.call_method0("start")?;
        Ok(RefreshWorker {
            stop: stop.unbind(),
            worker: worker.unbind(),
        })
    }

    fn refresh<'p>(
        slf: &Bound<'p, Self>,
        coordinator: &Obj<'p>,
        report_state: &Obj<'p>,
        console: &Obj<'p>,
        live: &Obj<'p>,
        stop: &Obj<'p>,
    ) -> PyResult<()> {
        let py = slf.py();
        let mut announced = false;
        while !stop.call_method0("is_set")?.is_truthy()? {
            let update = || -> PyResult<bool> {
                let paused = !coordinator.getattr("pause_reason")?.is_none();
                if paused && !announced && !console.getattr("is_terminal")?.is_truthy()? {
                    let message = format!(
                        "Paused: the LLM provider account is out of quota or credits. {}",
                        slf.borrow().notice
                    );
                    let kwargs =
                        kw!(py, "file" => py.import("sys")?.getattr("stderr")?, "flush" => true);
                    py.import("builtins")?
                        .call_method("print", (message,), Some(&kwargs))?;
                }
                live.call_method1("update", (Self::panel(slf, coordinator, report_state)?,))?;
                Ok(paused)
            };
            match update() {
                Ok(paused) => announced = paused,
                Err(err) if err.is_instance_of::<PyException>(py) => break,
                Err(err) => return Err(err),
            }
            if stop.call_method1("wait", (2,))?.is_truthy()? {
                break;
            }
        }
        Ok(())
    }
}

#[test]
fn quota_notice_preserves_budget_and_mode() -> PyResult<()> {
    Python::attach(|py| {
        let args = py.import("types")?.call_method0("SimpleNamespace")?;
        args.setattr("run_name", "example")?;
        let mut state = LiveStatus::new(&args)?;
        assert!(state.notice.contains("strix --resume example ("));
        assert_eq!(state.phase, "Starting up");
        state.note_phase("Ready".into());
        assert_eq!(state.phase, "Ready");
        args.setattr("non_interactive", true)?;
        args.setattr("max_budget_usd", 4.25)?;
        let state = LiveStatus::new(&args)?;
        assert!(state
            .notice
            .contains("strix -n --resume example --max-budget 4.25 ("));
        Ok(())
    })
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    m.add_class::<LiveStatus>()?;
    export!(
        m,
        unknown_model_panel,
        missing_config_panel,
        docker_missing_panel,
        image_error_panel,
        display_startup,
        display_completion_message,
        display_finding,
        summary_panel,
        live_status,
        _exception_messages,
        _subscription_error_hint,
        _print_error_panel,
        _print_model_connection_error,
        _print_cli_error
    )
}

#[pyfunction]
fn missing_config_panel<'p>(
    py: Python<'p>,
    required: Vec<String>,
    optional: Vec<String>,
) -> PyResult<Obj<'p>> {
    let t = blank(py)?;
    append(&t, "MISSING REQUIRED ENVIRONMENT VARIABLES", "bold red")?;
    append(&t, "\n\n", "white")?;
    for key in &required {
        append(&t, &format!("• {key}"), "bold yellow")?;
        append(&t, " is not set\n", "white")?;
    }
    if !optional.is_empty() {
        append(&t, "\nOptional environment variables:\n", "dim white")?;
        for key in &optional {
            append(&t, &format!("• {key}"), "dim yellow")?;
            append(&t, " is not set\n", "dim white")?;
        }
    }
    let describe = |key: &str, description: &str| -> PyResult<()> {
        append(&t, "• ", "white")?;
        append(&t, key, "bold cyan")?;
        append(&t, &format!(" - {description}\n"), "white")
    };
    append(&t, "\nRequired environment variables:\n", "white")?;
    for key in &required {
        if key == "STRIX_LLM" {
            describe(key,"Model name to use (e.g., 'openrouter/z-ai/glm-5.3' or 'anthropic/claude-opus-4-7')")?;
        }
    }
    let mut examples = Vec::new();
    if !optional.is_empty() {
        append(&t, "\nOptional environment variables:\n", "white")?;
        for key in &optional {
            let (description,example)=match key.as_str(){
 "LLM_API_BASE"=>("Custom API base URL if using local models (e.g., Ollama, LMStudio)","'http://localhost:11434'  # needed for local models only"),
 "PERPLEXITY_API_KEY"=>("API key for Perplexity AI web search (alternative to Exa)","'your-perplexity-key-here'"),
 "EXA_API_KEY"=>("API key for Exa web search (enables real-time research)","'your-exa-key-here'"),
 "STRIX_REASONING_EFFORT"=>("Reasoning effort level: none, minimal, low, medium, high, xhigh, max (default: high)","'high'"),
 _=>continue,
 };
            describe(key, description)?;
            examples.push(format!("export {key}={example}\n"));
        }
    }
    append(&t, "\nExample setup:\n", "white")?;
    append(
        &t,
        "export STRIX_LLM='openrouter/z-ai/glm-5.3'\n",
        "dim white",
    )?;
    for example in examples {
        append(&t, &example, "dim white")?;
    }
    panel(&t, TITLE, "red")
}

#[pyfunction]
fn docker_missing_panel(py: Python<'_>) -> PyResult<Obj<'_>> {
    let t = blank(py)?;
    append(&t, "DOCKER NOT INSTALLED", "bold red")?;
    append(&t,"\n\nThe 'docker' CLI was not found in your PATH.\nPlease install Docker and ensure the 'docker' command is available.\n\n","white")?;
    panel(&t, TITLE, "red")
}

#[pyfunction]
fn image_error_panel<'p>(py: Python<'p>, image: &str, error: &Obj<'p>) -> PyResult<Obj<'p>> {
    let t = blank(py)?;
    append(&t, "FAILED TO PULL IMAGE", "bold red")?;
    append(&t, &format!("\n\nCould not download: {image}\n"), "white")?;
    append(&t, &text(error)?, "dim red")?;
    panel(&t, TITLE, "red")
}

#[pyfunction]
fn unknown_model_panel<'p>(py: Python<'p>, model: &str) -> PyResult<Obj<'p>> {
    let t = blank(py)?;
    append(&t, "UNKNOWN MODEL NAME", "bold yellow")?;
    append(&t, "\n\n", "white")?;
    append(&t, &format!("'{model}'"), "bold cyan")?;
    append(&t," is not a known OpenAI model. Bare names route to OpenAI by default.\nIf you meant a non-OpenAI provider, use the '","white")?;
    append(&t, "<provider>/<model>", "bold cyan")?;
    append(
        &t,
        "' form, e.g. 'anthropic/claude-opus-4-7', 'deepseek/deepseek-v4-pro'.",
        "white",
    )?;
    panel(&t, TITLE, "yellow")
}

#[test]
fn rich_panels_keep_user_content_literal() -> PyResult<()> {
    Python::attach(|py| {
        let c = py.import("unittest.mock")?.call_method0("Mock")?;
        let targets = PyList::empty(py);
        for name in ["[red]one[/]", "two"] {
            targets.append(kw!(py,"original"=>name))?;
        }
        let args = py.import("types")?.call_method(
            "SimpleNamespace",
            (),
            Some(&kw!(py,"targets_info"=>targets,"run_name"=>"example")),
        )?;
        display_startup(&c, &args)?;
        let panel = c
            .getattr("print")?
            .getattr("call_args_list")?
            .get_item(1)?
            .getattr("args")?
            .get_item(0)?;
        let plain = text(&panel.getattr("renderable")?.getattr("plain")?)?;
        assert!(plain.contains(
            "Target  2 targets\n        [red]one[/]\n        two\nOutput  strix_runs/example"
        ));
        let info = missing_config_panel(py, vec!["STRIX_LLM".into()], vec!["LLM_API_BASE".into()])?;
        let content = text(&info.getattr("renderable")?.getattr("plain")?)?;
        assert!(content.contains("• STRIX_LLM is not set"));
        assert!(content.contains("export LLM_API_BASE="));
        Ok(())
    })
}

pub(super) fn docker_connection_panel<'p>(exc: &Obj<'p>) -> PyResult<Obj<'p>> {
    let body = blank(exc.py())?;
    let endpoint = exc.getattr("endpoint")?.getattr("label")?;
    append(&body, "DOCKER NOT AVAILABLE", "bold red")?;
    append(&body, "\n\n", "white")?;
    append(
        &body,
        &format!("Cannot connect to Docker at {endpoint}.\n"),
        "white",
    )?;
    append(&body, &format!("{}\n\n", exc.getattr("detail")?), "dim red")?;
    append(&body,"Make sure Docker is running. If `docker info` works in this shell, strix uses the same daemon. Otherwise set DOCKER_HOST.\n","white")?;
    panel(&body, TITLE, "red")
}
