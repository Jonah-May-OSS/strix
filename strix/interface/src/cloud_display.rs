use crate::api::*;

fn json_out(payload: &Map<'_>, pretty: bool) -> PyResult<()> {
    let py = payload.py();
    let opts = kw!(py,"default"=>py.get_type::<PyString>());
    if pretty {
        opts.set_item("indent", 2)?;
    }
    let data = py
        .import("json")?
        .call_method("dumps", (payload,), Some(&opts))?;
    py.import("sys")?
        .getattr("stdout")?
        .call_method1("write", (format!("{data}\n"),))?;
    Ok(())
}

#[pyfunction]
fn _print_usage(console: &Obj<'_>) -> PyResult<()> {
    let cloud = console.py().import("strix.interface.cloud")?;
    console.call_method1("print", (cloud.getattr("_USAGE_HEADER")?,))?;
    let helps = cloud.getattr("GROUP_HELP")?;
    for group in cloud.getattr("SPEC")?.try_iter()? {
        let name = text(&group?)?;
        say(console, &format!("  {name:<14}{}", field(&helps, &name)?))?;
    }
    console.call_method1("print", (cloud.getattr("_USAGE_FOOTER")?,))?;
    Ok(())
}

#[pyfunction(signature=(console,group,*,as_json=false,error=None))]
fn _print_verbs(
    console: &Obj<'_>,
    group: &str,
    as_json: bool,
    error: Option<&str>,
) -> PyResult<()> {
    let py = console.py();
    let cmds = py
        .import("strix.interface.cloud")?
        .getattr("SPEC")?
        .get_item(group)?;
    let verbs = PyList::empty(py);
    let command = format!("strix cloud {group}");
    if !as_json {
        say(console, &format!("[bold]{command}[/] verbs:"))?;
    }
    let show = |name: &str, help: &str| -> PyResult<()> {
        if as_json {
            verbs.append(kw!(py,"name"=>name,"help"=>help))
        } else {
            say(console, &format!("  {name:<28}{help}"))
        }
    };
    for (verb, cmd) in cmds.cast::<PyDict>()?.iter() {
        show(&text(&verb)?, &text(&cmd.getattr("help")?)?)?;
    }
    if group == "workspaces" {
        show("use", "Switch the stored token to another workspace.")?;
    }
    if as_json {
        let payload = kw!(py,"command"=>command,"verbs"=>verbs);
        if let Some(error) = error.filter(|e| !e.is_empty()) {
            payload.set_item("error", error)?;
        }
        json_out(&payload, true)?;
    }
    Ok(())
}

#[pyfunction]
fn _print_usage_json(py: Python<'_>) -> PyResult<()> {
    let cloud = py.import("strix.interface.cloud")?;
    let resources = PyList::empty(py);
    let helps = cloud.getattr("GROUP_HELP")?;
    for group in cloud.getattr("SPEC")?.try_iter()? {
        let name = text(&group?)?;
        resources.append(kw!(py,"name"=>&name,"help"=>field(&helps,&name)?))?;
    }
    json_out(
        &kw!(py,"command"=>"strix cloud","session_commands"=>["login","logout","whoami","session","credits"],"resource_commands"=>resources),
        true,
    )
}

fn target<'p>(c: &Obj<'p>, stderr: bool) -> PyResult<Obj<'p>> {
    if !stderr {
        return Ok(c.clone());
    }
    let py = c.py();
    py.import("rich.console")?
        .call_method("Console", (), Some(&kw!(py,"stderr"=>true)))
}

#[pyfunction(signature=(console,exc,*,as_json,to_stderr=false))]
fn _emit_error(console: &Obj<'_>, exc: &Obj<'_>, as_json: bool, to_stderr: bool) -> PyResult<()> {
    let py = console.py();
    let next = exc.getattr("next_step")?;
    if as_json {
        let raw = exc.getattr("payload")?;
        let payload = if let Ok(dict) = raw.cast::<PyDict>() {
            let body = dict.copy()?;
            body.call_method1("setdefault", ("error", exc.str()?))?;
            if body.contains("detail")? && get(&body, "detail")?.eq(get(&body, "error")?)? {
                body.del_item("detail")?;
            }
            body
        } else {
            let body = kw!(py,"error"=>exc.str()?);
            if !raw.is_none() {
                body.set_item("detail", raw)?;
            }
            body
        };
        if next.is_truthy()? {
            payload.set_item("next_step", next)?;
        }
        return json_out(&payload, true);
    }
    let c = target(console, to_stderr)?;
    say(&c, &format!("[red]Error:[/] {}", markup(exc)?))?;
    if next.is_truthy()? {
        say(&c, &format!("[yellow]Next step:[/] {}", markup(&next)?))?;
    }
    Ok(())
}

#[pyfunction(signature=(console,*,as_json,to_stderr))]
fn _emit_interrupted(console: &Obj<'_>, as_json: bool, to_stderr: bool) -> PyResult<()> {
    if as_json && !to_stderr {
        return json_out(
            &kw!(console.py(),"error"=>"Interrupted.","interrupted"=>true),
            false,
        );
    }
    say(&target(console, to_stderr)?, "[yellow]Interrupted.[/]")
}

#[pyfunction]
fn topup_url(py: Python<'_>) -> PyResult<String> {
    Ok(format!(
        "{}/settings/billing",
        http(py)?.call_method0("app_url")?
    ))
}

#[pyfunction(signature=(url=None))]
fn topup_next_step(py: Python<'_>, url: Option<&str>) -> PyResult<String> {
    let h = http(py)?;
    let link = match url.filter(|s| !s.is_empty()) {
        Some(v) => v.to_owned(),
        None => text(&h.call_method0("topup_url")?)?,
    };
    Ok(format!("Buy credits with \x60{}\x60 or at {link}. Run \x60{}\x60 to see the balance. Then retry this command.",h.getattr("TOPUP_COMMAND")?,h.getattr("BALANCE_COMMAND")?))
}

#[pyfunction(signature=(data,*,detail=""))]
fn payment_required_error<'p>(py: Python<'p>, data: &Obj<'p>, detail: &str) -> PyResult<Obj<'p>> {
    let h = http(py)?;
    let mut hint = String::new();
    let mut url = None;
    if data.is_instance_of::<PyDict>() {
        hint = field(data, "hint")?.trim().to_string();
        url = get(data, "topup_url")?
            .extract::<String>()
            .ok()
            .filter(|s| s.starts_with("https://"));
    }
    let msg = detail.trim();
    let msg = msg.strip_suffix(&hint).unwrap_or(msg).trim();
    let msg = if msg.is_empty() {
        "Not enough credits to run this command."
    } else {
        msg
    };
    if hint.is_empty() {
        hint = h.call_method1("topup_next_step", (url,))?.extract()?;
    }
    h.call_method(
        "CloudError",
        (msg,),
        Some(&kw!(py,"exit_code"=>h.getattr("EXIT_PAYMENT")?,"payload"=>data,"next_step"=>hint)),
    )
}

/// Parse without touching the transport. Preserve integer exits (including
/// zero for help) and decide where diagnostics go before output begins.
#[pyfunction]
fn cloud_console_options<'p>(
    console: &Obj<'p>,
    group: &str,
    verb_label: &str,
    cmd: &Obj<'p>,
    argv: &Bound<'p, PyList>,
) -> PyResult<Obj<'p>> {
    let py = console.py();
    let runner = py.import("strix.interface.cloud.runner")?;
    let parser = runner.call_method1("_build_parser", (group, verb_label, cmd))?;
    let args = runner
        .getattr("display")?
        .call_method1("parse_cloud_args", (console, parser, cmd, argv))?;
    if args.is_instance_of::<pyo3::types::PyInt>() {
        return Ok(args);
    }
    let path = runner
        .getattr("arguments")?
        .call_method1("format_path", (cmd, &args))?;
    let flag = attr(&args, "json")?.is_truthy()?;
    let json = runner.call_method("json_mode", (), Some(&kw!(py,"flag"=>flag)))?;
    let binary = runner.call_method1("_uses_raw_binary_stdout", (cmd, &args))?;
    let token = attr(&args, "token")?;
    Ok((args, path, json, binary, token)
        .into_pyobject(py)?
        .into_any())
}

/// During parsing, diagnostics must not corrupt redirected file bytes.
/// Determine the stream from raw arguments until argparse returns a namespace.
#[pyfunction]
fn parse_cloud_args<'p>(
    console: &Obj<'p>,
    parser: &Obj<'p>,
    cmd: &Obj<'p>,
    argv: &Bound<'p, PyList>,
) -> PyResult<Obj<'p>> {
    use pyo3::types::PyInt;
    let py = console.py();
    let runner = py.import("strix.interface.cloud.runner")?;
    let as_json = runner
        .call_method(
            "json_mode",
            (),
            Some(&kw!(py,"flag"=>argv.contains("--json")?)),
        )?
        .is_truthy()?;
    let binary = runner
        .call_method1("_argv_uses_raw_binary_stdout", (cmd, argv))?
        .is_truthy()?;
    match parser.call_method1("parse_args", (argv,)) {
        Ok(args) => Ok(args),
        Err(err) if err.is_instance_of::<PySystemExit>(py) => {
            let code = err.value(py).getattr("code")?;
            if code.is_instance_of::<PyInt>() {
                return Ok(code);
            }
            Ok(2_i32.into_pyobject(py)?.into_any())
        }
        Err(err)
            if err.is_instance_of::<PyKeyboardInterrupt>(py)
                || err.is_instance(py, &http(py)?.getattr("CloudError")?) =>
        {
            let code = command_failure(console, err.value(py), as_json, binary)?;
            Ok(code.into_pyobject(py)?.into_any())
        }
        Err(err) => Err(err),
    }
}

#[pyfunction]
fn command_failure(console: &Obj<'_>, exc: &Obj<'_>, as_json: bool, binary: bool) -> PyResult<i32> {
    if exc.is_instance_of::<PyKeyboardInterrupt>() {
        _emit_interrupted(console, as_json, binary)?;
        Ok(130)
    } else {
        _emit_error(console, exc, as_json && !binary, binary)?;
        exc.getattr("exit_code")?.extract()
    }
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        _format_mib,
        _format_bytes,
        command_failure,
        cloud_console_options,
        parse_cloud_args,
        _print_usage,
        _print_usage_json,
        _print_verbs,
        _emit_error,
        _emit_interrupted,
        topup_url,
        topup_next_step,
        payment_required_error
    )
}

#[pyfunction]
fn _format_mib(size: u64) -> String {
    format!("{:.1} MiB", size as f64 / 1048576.0)
}
#[pyfunction]
pub(super) fn _format_bytes(value: u64) -> String {
    match value {
        0..=1023 => format!("{value} B"),
        1024..=1048575 => format!("{:.1} KB", value as f64 / 1024.0),
        _ => format!("{:.1} MB", value as f64 / 1048576.0),
    }
}

#[test]
fn byte_units_and_rounding() {
    assert_eq!(_format_bytes(1023), "1023 B");
    assert_eq!(_format_bytes(1280), "1.2 KB");
    assert_eq!(_format_bytes(1048576), "1.0 MB");
    assert_eq!(_format_mib(1572864), "1.5 MiB");
}
