//! Cloud command-line presentation. Keep help available without the HTTP stack.
#[macro_use]
#[path = "../../shared/api.rs"]
mod api;
use api::*;
use pyo3::exceptions::PyAttributeError;

fn help_token(s: &str) -> bool {
    matches!(s, "-h" | "--help" | "help")
}

fn help(args: &[String]) -> bool {
    let mut flags = args.iter().filter(|s| *s != "--json");
    flags.next().is_some_and(|flag| help_token(flag)) && flags.next().is_none()
}

#[pyfunction]
fn _is_help_request(argv: Vec<String>) -> bool {
    help(&argv)
}

#[pyfunction]
fn __getattr__<'p>(py: Python<'p>, name: &str) -> PyResult<Obj<'p>> {
    // Defer importing children until Python has initialized the package path.
    match name {
        "SPEC" | "DEFAULT_VERBS" | "GROUP_HELP" => {
            py.import("strix.interface.cloud.spec")?.getattr(name)
        }
        "json_mode" => py.import("strix.interface.cloud.render")?.getattr(name),
        _ => Err(PyAttributeError::new_err(format!(
            "module 'strix.interface.cloud' has no attribute '{name}'"
        ))),
    }
}

fn json_error(py: Python<'_>, message: &str, interrupted: bool) -> PyResult<()> {
    let payload = kw!(py,"error"=>message);
    if interrupted {
        payload.set_item("interrupted", true)?;
    }
    let json = py.import("json")?.call_method1("dumps", (payload,))?;
    py.import("sys")?
        .getattr("stdout")?
        .call_method1("write", (format!("{json}\n"),))?;
    Ok(())
}

#[pyfunction]
fn _run_session(_console: &Obj<'_>, group: &str, mut rest: Vec<String>) -> PyResult<i32> {
    if rest.first().is_some_and(|s| s == "help") {
        rest[0] = "--help".into();
    }
    match group {
        "logout" => rest.insert(0, "logout".into()),
        "whoami" => rest.insert(0, "status".into()),
        _ => {}
    }
    _console
        .py()
        .import("strix.interface.platform_cli")?
        .call_method1("run_login", (rest,))?
        .extract()
}

fn use_workspace(c: &Obj<'_>, rest: &[String]) -> PyResult<i32> {
    let py = c.py();
    let error = http(py)?.getattr("CloudError")?;
    match py
        .import("strix.interface.cloud.workspaces")?
        .call_method1("run_workspace_use", (rest[1..].to_vec(),))
    {
        Err(e) if e.is_instance(py, &error) => {
            let exc = e.value(py);
            if rest.iter().any(|s| s == "--json") {
                json_error(py, &text(exc)?, false)?;
            } else {
                say(c, &format!("[red]Error:[/] {}", markup(exc)?))?;
            }
            exc.getattr("exit_code")?.extract()
        }
        result => result?.extract(),
    }
}

#[pyfunction(pass_module)]
fn _run_cloud(m: &Module<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let c = m.call_method0("Console")?;
    let json = m
        .call_method(
            "json_mode",
            (),
            Some(&kw!(py,"flag"=>argv.iter().any(|arg|arg=="--json"))),
        )?
        .is_truthy()?;
    if argv.is_empty() || help(&argv) || argv == ["--json"] {
        if json || argv == ["--json"] {
            m.call_method0("_print_usage_json")?;
        } else {
            m.call_method1("_print_usage", (c,))?;
        }
        return Ok(0);
    }
    let mut rest = argv[1..].to_vec();
    let group = match argv[0].as_str() {
        "login" | "logout" | "whoami" => return _run_session(&c, &argv[0], rest),
        "session" => {
            return py
                .import("strix.interface.cloud.session")?
                .call_method1("run_session", (rest,))?
                .extract()
        }
        "credits" => {
            rest.insert(0, "credits".into());
            "billing"
        }
        "workspace" => "workspaces",
        group => group,
    };
    if group == "workspaces" && rest.first().is_some_and(|v| v == "use") {
        return use_workspace(&c, &rest);
    }
    if !m.getattr("SPEC")?.contains(group)? {
        if json {
            json_error(py, &format!("unknown command: {group}"), false)?;
        } else {
            say(
                &c,
                &format!("[red]Unknown command:[/] {}", mark(py, group)?),
            )?;
            m.call_method1("_print_usage", (c,))?;
        }
        return Ok(2);
    }
    let runner = py.import("strix.interface.cloud.runner")?;
    let group_help = help(&rest);
    if !group_help {
        let resolved = runner.call_method1("resolve", (group, &rest))?;
        if !resolved.is_none() {
            let remaining = resolved.get_item(1)?;
            let mut verb = rest[..rest.len() - remaining.len()?].join(" ");
            if verb.is_empty() {
                verb = field(&m.getattr("DEFAULT_VERBS")?, group)?;
            }
            return runner
                .call_method1("run", (group, verb, resolved.get_item(0)?, remaining))?
                .extract();
        }
    }
    let invalid = !group_help && rest.iter().any(|arg| arg != "--json");
    let opts = kw!(py,"as_json"=>json,"error"=>invalid.then_some("unknown verb"));
    m.call_method("_print_verbs", (c, group), Some(&opts))?;
    Ok(if invalid { 2 } else { 0 })
}

#[pyfunction(pass_module)]
fn run_cloud(m: &Module<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let explicit = argv.iter().any(|arg| arg == "--json");
    match m.call_method1("_run_cloud", (argv,)) {
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => {
            if m.call_method("json_mode", (), Some(&kw!(py,"flag"=>explicit)))?
                .is_truthy()?
            {
                json_error(py, "Interrupted.", true)?;
            } else {
                let stderr = m.call_method("Console", (), Some(&kw!(py,"stderr"=>true)))?;
                say(&stderr, "[yellow]Interrupted.[/]")?;
            }
            Ok(130)
        }
        result => result?.extract(),
    }
}

#[pymodule(gil_used = true)]
fn cloud(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let display = py.import("strix.interface")?.getattr("display")?;
    for name in ["_print_usage", "_print_usage_json", "_print_verbs"] {
        m.add(name, display.getattr(name)?)?;
    }
    m.add("Console", py.import("rich.console")?.getattr("Console")?)?;
    m.add(
        "_USAGE_HEADER",
        r#"[bold]Usage:[/] strix cloud <command> [arguments]

[bold]Session commands:[/]
  login       Sign in to the managed platform and store an API token
  logout      Remove the stored API token
  whoami      Show the stored account, workspace, and token state
  session     Inspect or narrow the remote CLI session
  credits     Show the credit balance of the workspace

[bold]Resource commands:[/]"#,
    )?;
    m.add(
        "_USAGE_FOOTER",
        r#"
Run [bold]strix cloud <command> help[/] to list its verbs. Common read-only
commands may also run their default verb when no verb is given.
Every REST resource command accepts [bold]--json[/] and [bold]--token[/]. Write
commands accept [bold]--data[/] with a JSON object of extra request fields.
Login is an interactive device flow; [bold]whoami[/] and [bold]logout[/] also
produce JSON automatically when output is redirected.
API reference: https://docs.app.strix.ai"#,
    )?;
    export!(
        m,
        _is_help_request,
        _run_session,
        _run_cloud,
        run_cloud,
        __getattr__
    )
}

#[test]
fn only_a_single_help_token_and_json_flags_select_help() {
    assert!(help(&["--json".into(), "help".into()]));
    assert!(help(&["-h".into(), "--json".into()]));
    assert!(!help(&["--json".into()]));
    assert!(!help(&["help".into(), "--help".into()]));
    assert!(!help(&["list".into(), "--help".into()]));
}
