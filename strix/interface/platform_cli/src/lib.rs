#[macro_use]
#[path = "../../shared/api.rs"]
mod api;
use api::*;

mod device;
mod options;
mod selection;
use device::_run_device_flow;
use selection::{_choose_scopes, _choose_workspace};
pyo3::create_exception!(platform_cli, PlatformAuthError, PyException);

#[pyfunction]
fn _app_url(py: Python<'_>) -> PyResult<String> {
    py.import("strix.config")?
        .call_method0("load_settings")?
        .getattr("viewer")?
        .getattr("app_url")?
        .call_method1("rstrip", ("/",))?
        .extract()
}

#[pyfunction(pass_module,signature=(*,device_name=None))]
fn read_or_create_identity<'p>(m: &Module<'p>, device_name: Option<&str>) -> PyResult<Map<'p>> {
    let py = m.py();
    let host = native(py)?;
    let binary = host.call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?;
    if binary.is_none() {
        return Err(PyFileNotFoundError::new_err(
            "Install strix-report or configure STRIX_REPORT_BIN",
        ));
    }
    let fields = kw!(py,"directory"=>m.getattr("AUTH_PATH")?.getattr("parent")?.str()?,"device_name"=>device_name);
    let json = py.import("json")?;
    let payload = json
        .call_method1("dumps", (fields,))?
        .call_method0("encode")?;
    let args = vec![text(&binary)?, "cli-identity".into()];
    let result = match host
        .call_method1("run_native", (args, payload))
        .and_then(|raw| json.call_method1("loads", (raw,)))
    {
        Err(e)
            if e.is_instance_of::<PyValueError>(py)
                || e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?) =>
        {
            return Err(PyOSError::new_err("CLI identity helper failed"))
        }
        other => other?,
    };
    let invalid = || PyOSError::new_err("Invalid CLI identity response");
    let record = result.cast::<PyDict>().map_err(|_| invalid())?;
    if let Some(message) = record.get_item("error")? {
        return Err(PyValueError::new_err(text(&message)?));
    }
    let out = PyDict::new(py);
    for k in ["client_instance_id", "device_name"] {
        let value = get(record, k)?;
        if !value.is_instance_of::<PyString>() || !value.is_truthy()? {
            return Err(invalid());
        }
        out.set_item(k, value)?;
    }
    Ok(out)
}

fn profile<'p>(m: &Module<'p>, op: &str, fields: Option<&Map<'p>>) -> PyResult<Obj<'p>> {
    m.py().import("strix.utils.local_policy")?.call_method(
        "profile",
        (m.getattr("AUTH_PATH")?, op),
        fields,
    )
}
#[pyfunction(pass_module)]
fn read_record<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    profile(m, "read", None)
}
#[pyfunction(pass_module)]
fn save_record(m: &Module<'_>, record: &Obj<'_>) -> PyResult<()> {
    profile(m, "save", Some(&kw!(m.py(),"record"=>record)))?;
    Ok(())
}
#[pyfunction(pass_module)]
fn update_scope_metadata(m: &Module<'_>, result: &Map<'_>) -> PyResult<()> {
    let fields = PyDict::new(m.py());
    for k in [
        "scopes",
        "requested_scopes",
        "scope_ceiling",
        "scope_profile",
    ] {
        if let Some(v) = result.get_item(k)? {
            fields.set_item(k, v)?;
        }
    }
    profile(m, "scopes", Some(&kw!(m.py(),"fields"=>fields)))?;
    Ok(())
}
#[pyfunction(pass_module)]
fn logout(m: &Module<'_>) -> PyResult<bool> {
    match profile(m, "remove", None) {
        Ok(_) => Ok(true),
        Err(e) if e.is_instance_of::<PyOSError>(m.py()) => Ok(false),
        Err(e) => Err(e),
    }
}
#[pyfunction(pass_module)]
fn _print_success(m: &Module<'_>, console: &Obj<'_>, record: &Obj<'_>) -> PyResult<()> {
    terminal(m.py())?.call_method(
        "print_account",
        (console, "login", record),
        Some(&kw!(m.py(),"path"=>m.getattr("AUTH_PATH")?)),
    )?;
    Ok(())
}

// Never follow redirects when attaching a stored bearer.
fn revoke(record: &Obj<'_>) -> PyResult<Option<String>> {
    let py = record.py();
    let url = get(record, "app_url")?;
    if !url.is_instance_of::<PyString>() || !url.is_truthy()? {
        return Ok(Some(
            "the stored sign-in has no trusted platform URL; use --local-only to remove it".into(),
        ));
    }
    let headers = kw!(py,"Authorization"=>format!("Bearer {}",record.get_item("api_token")?));
    let workspace = get(record, "organization_id")?;
    if workspace.is_instance_of::<PyString>() && workspace.is_truthy()? {
        headers.set_item("X-Strix-Workspace", workspace)?;
    }
    let requests = py.import("requests")?;
    let target = format!("{}/api/v1/cli/session", text(&url)?.trim_end_matches('/'));
    let result = requests.call_method(
        "delete",
        (target,),
        Some(&kw!(py,"headers"=>headers,"timeout"=>30,"allow_redirects"=>false)),
    );
    let reason = match result {
        Ok(r) => {
            if matches!(r.getattr("status_code")?.extract::<u16>()?, 200 | 204 | 401) {
                return Ok(None);
            }
            device::detail(&r)?
        }
        Err(e) if e.is_instance(py, &requests.getattr("RequestException")?) => text(e.value(py))?,
        Err(e) => return Err(e),
    };
    Ok(Some(format!(
        "could not revoke the remote CLI session: {reason}"
    )))
}

fn login(m: &Module<'_>, c: &Obj<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let parser = py.import("argparse")?.call_method(
        "ArgumentParser",
        (),
        Some(&kw!(py,"prog"=>"strix cloud login")),
    )?;
    options::login(&parser)?;
    let prior = read_record(m)?;
    let args = match parser.call_method1("parse_args", (argv,)) {
        Err(e) if e.is_instance_of::<PySystemExit>(py) => {
            return Ok(e.value(py).getattr("code")?.extract().unwrap_or(2))
        }
        other => other?,
    };
    let app = m.call_method0("_app_url")?;
    let host = py
        .import("urllib.parse")?
        .call_method1("urlparse", (&app,))?
        .getattr("netloc")?;
    let label = markup(if host.is_truthy()? { &host } else { &app })?;
    say(c, "")?;
    say(
        c,
        &format!("[bold]Signing in to the Strix platform[/] [dim]({label})[/]"),
    )?;
    say(
        c,
        "[dim]This creates your account and workspace when needed, and stores an API token.[/]",
    )?;
    say(c, "")?;
    let opts = kw!(py,"open_browser"=>!args.getattr("no_browser")?.is_truthy()?);
    for key in ["scopes", "scope_profile", "workspace", "device_name"] {
        opts.set_item(key, args.getattr(key)?)?;
    }
    let record = match m.call_method("_run_device_flow", (c,), Some(&opts)) {
        Err(e) if e.is_instance_of::<PlatformAuthError>(py) => {
            say(
                c,
                &format!("[red]Sign-in failed:[/] {}", markup(e.value(py))?),
            )?;
            return Ok(1);
        }
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => {
            say(c, "\n[yellow]Sign-in cancelled.[/]")?;
            return Ok(130);
        }
        other => other?,
    };
    if let Err(e) = save_record(m, &record) {
        if !e.is_instance_of::<PyOSError>(py) {
            return Err(e);
        }
        say(
            c,
            &format!(
                "[red]Sign-in succeeded, but the token could not be stored:[/] {}",
                markup(e.value(py))?
            ),
        )?;
        say(
            c,
            &format!(
                "[dim]Check that {} is writable, then run `strix cloud login` again.[/]",
                markup(&m.getattr("AUTH_PATH")?.getattr("parent")?)?
            ),
        )?;
        return Ok(1);
    }
    if prior.is_truthy()?
        && !get(&prior, "api_token")?.eq(get(&record, "api_token")?)?
        && get(&prior, "app_url")?.eq(get(&record, "app_url")?)?
    {
        if let Err(e) = revoke(&prior) {
            if !e.is_instance_of::<pyo3::exceptions::PyKeyError>(py) {
                return Err(e);
            }
        }
    }
    _print_success(m, c, &record)?;
    Ok(0)
}

fn write(data: &Obj<'_>, pretty: bool) -> PyResult<()> {
    let py = data.py();
    let opts = PyDict::new(py);
    if pretty {
        opts.set_item("indent", 2)?;
    }
    let line = py
        .import("json")?
        .call_method("dumps", (data,), Some(&opts))?;
    py.import("sys")?
        .getattr("stdout")?
        .call_method1("write", (format!("{line}\n"),))?;
    Ok(())
}

fn status(m: &Module<'_>, c: &Obj<'_>, args: &Obj<'_>, json: bool) -> PyResult<i32> {
    let py = m.py();
    let info = profile(m, "status", None)?;
    if info.is_none() {
        if json {
            write(
                &kw!(py,"signed_in"=>false,"error"=>"Not signed in").into_any(),
                false,
            )?;
        } else {
            say(
                c,
                "[yellow]Not signed in.[/] Run [bold]strix cloud login[/] to sign in.",
            )?;
        }
        return Ok(1);
    }
    let data = info.get_item("public")?;
    if json {
        write(&data, true)?;
    } else {
        let record = data.cast::<PyDict>()?.copy()?;
        record.set_item("scope_profile", info.get_item("scope_profile")?)?;
        terminal(py)?.call_method(
            "print_account",
            (c, "whoami", record),
            Some(&kw!(py,"show"=>args.getattr("show_scopes")?)),
        )?;
    }
    Ok(0)
}

fn sign_out(m: &Module<'_>, c: &Obj<'_>, args: &Obj<'_>, json: bool) -> PyResult<i32> {
    let py = m.py();
    let path = m.getattr("AUTH_PATH")?;
    if !path.call_method0("exists")?.is_truthy()? {
        if json {
            write(
                &kw!(py,"signed_in"=>false,"removed"=>false).into_any(),
                false,
            )?;
        } else {
            say(c, "[yellow]Not signed in.[/]")?;
        }
        return Ok(0);
    }
    let local = args.getattr("local_only")?.is_truthy()?;
    let mut revoked = false;
    if !local {
        let record = read_record(m)?;
        if !record.is_none() {
            if let Some(message) = revoke(&record)? {
                if json {
                    write(&kw!(py,"error"=>message,"removed"=>false).into_any(), false)?;
                } else {
                    say(
                        c,
                        &format!("[red]Sign-out failed:[/] {}", mark(py, &message)?),
                    )?;
                    say(
                        c,
                        "[dim]The local token was kept so you can safely retry.[/]",
                    )?;
                }
                return Ok(1);
            }
            revoked = true;
        }
    }
    if !logout(m)? {
        if json {
            write(&kw!(py,"error"=>"Could not remove the stored API token","signed_in"=>true,"removed"=>false).into_any(),false)?;
        } else {
            say(
                c,
                &format!(
                    "[red]Could not remove the stored API token.[/] Delete {} manually.",
                    markup(&path)?
                ),
            )?;
        }
        return Ok(1);
    }
    if json {
        write(&kw!(py,"signed_in"=>false,"removed"=>true,"remotely_revoked"=>revoked,"local_only"=>local).into_any(),false)?;
    } else if local {
        say(c,"[yellow]Local sign-out only.[/] The remote CLI session is still active; revoke it from API Access if needed.")?;
    } else {
        say(
            c,
            "[green]Signed out.[/] The CLI session was revoked and removed locally.",
        )?;
    }
    Ok(0)
}

#[pyfunction(pass_module)]
fn run_login(m: &Module<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let c = console(py)?;
    let show = match argv.first().map(String::as_str) {
        Some("status") => true,
        Some("logout") => false,
        _ => return login(m, &c, argv),
    };
    let parser = if show {
        let p = cloud_parser(
            py,
            "strix cloud whoami",
            Some("Show the stored managed-platform account, workspace, scopes, and expiry."),
        )?;
        options::status(&p)?;
        p
    } else {
        let p = cloud_parser(
            py,
            "strix cloud logout",
            Some("Revoke this CLI session and remove its token from this machine."),
        )?;
        options::logout(&p)?;
        p
    };
    let args = match parser.call_method1("parse_args", (argv[1..].to_vec(),)) {
        Err(e) if e.is_instance_of::<PySystemExit>(py) => {
            return Ok(e.value(py).getattr("code")?.extract().unwrap_or(2))
        }
        Err(e) if e.is_instance(py, &http(py)?.getattr("CloudError")?) => {
            let message = text(e.value(py))?;
            if json_mode(py, argv.iter().any(|v| v == "--json"))? {
                write(&kw!(py,"error"=>message).into_any(), false)?;
            } else {
                say(&c, &format!("[red]Error:[/] {}", mark(py, &message)?))?;
            }
            return Ok(2);
        }
        other => other?,
    };
    let json = json_mode(py, args.getattr("json")?.is_truthy()?)?;
    if show {
        status(m, &c, &args, json)
    } else {
        sign_out(m, &c, &args, json)
    }
}

#[pymodule(gil_used = true)]
fn platform_cli(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("PlatformAuthError", py.get_type::<PlatformAuthError>())?;
    m.add("AUTH_PATH", private_path(py, "platform-auth.json")?)?;
    export!(
        m,
        read_record,
        save_record,
        logout,
        read_or_create_identity,
        update_scope_metadata,
        run_login,
        _app_url,
        _choose_workspace,
        _choose_scopes,
        _run_device_flow,
        _print_success
    )
}
