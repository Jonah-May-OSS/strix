#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

mod options;

fn help(c: &Obj<'_>) -> PyResult<()> {
    for line in [
        "[bold]strix cloud session[/] commands:",
        "  show                         Show the remote CLI session (default).",
        "  scopes                       Show granted scopes and consent ceiling.",
        "  scopes set PROFILE           Use minimal, recommended, or full.",
        "  scopes set --scopes SCOPE…   Use a custom set within the ceiling.",
    ] {
        say(c, line)?;
    }
    Ok(())
}

#[pyfunction]
fn run_session(py: Python<'_>, argv: Vec<String>) -> PyResult<i32> {
    let c = console(py)?;
    let mut rest = argv.as_slice();
    let mut verb = "show";
    if let Some((head, tail)) = rest.split_first() {
        if !head.starts_with('-') {
            verb = head;
            rest = tail;
        }
    }
    let usage = ["--help".into()];
    if verb == "help" {
        rest = &usage;
    }
    let set = verb == "scopes" && rest.first().is_some_and(|x| x == "set");
    if set {
        rest = &rest[1..];
    }
    if verb != "scopes" && verb != "show" && verb != "help" {
        say(
            &c,
            &format!("[red]Unknown session command:[/] {}", mark(py, verb)?),
        )?;
        help(&c)?;
        return Ok(2);
    }
    let json = json_mode(py, rest.iter().any(|v| v == "--json"))?;
    let run = || -> PyResult<i32> {
        let parser = if set {
            let parser = cloud_parser(
                py,
                "strix cloud session scopes set",
                Some("Change scopes within the access approved at browser sign-in."),
            )?;
            options::run_scopes_set(&parser)?;
            parser
        } else {
            cloud_parser(
                py,
                &format!(
                    "strix cloud session {}",
                    if verb == "help" { "show" } else { verb }
                ),
                None,
            )?
        };
        options::common(&parser)?;
        let args = parser.call_method1("parse_args", (rest.to_vec(),))?;
        let external = configure(&args)?;
        let opts = kw!(py,"token"=>args.getattr("token")?);
        if set {
            let profile = args.getattr("profile")?;
            let body = if profile.is_truthy()? {
                kw!(py,"scope_profile"=>profile)
            } else {
                kw!(py,"scope_profile"=>"custom","scopes"=>args.getattr("scopes")?)
            };
            opts.set_item("body", body)?;
        }
        let client = http(py)?;
        let response = client.call_method(
            "request",
            (if set { "PATCH" } else { "GET" }, "/cli/session"),
            Some(&opts),
        )?;
        let result = client.call_method1("check", (response,))?;
        if !result.is_instance_of::<PyDict>() {
            return Err(cloud_error(py, "invalid CLI session response")?);
        }
        if set && !external {
            if let Err(e) = py
                .import("strix.interface.platform_cli")?
                .call_method1("update_scope_metadata", (&result,))
            {
                if e.is_instance_of::<PyOSError>(py) {
                    return Err(cloud_error(
                        py,
                        "Session changed remotely, but local scope metadata could not be saved.",
                    )?);
                }
                return Err(e);
            }
        }
        if json {
            emit(&c, &result, true)?;
        } else {
            let view = if set {
                "updated"
            } else if verb == "scopes" {
                "scopes"
            } else {
                "session"
            };
            terminal(py)?.call_method(
                "print_account",
                (&c, view, result),
                Some(&kw!(py,"show"=>args.getattr("show_scopes")?)),
            )?;
        }
        Ok(0)
    };
    run().or_else(|e| cloud_failure(&c, e, json, true))
}

#[pyfunction(signature=(console,error,*,as_json))]
fn _error(console: &Obj<'_>, error: &Obj<'_>, as_json: bool) -> PyResult<i32> {
    cloud_failure(console, PyErr::from_value(error.clone()), as_json, true)
}

#[pymodule(gil_used = true)]
fn session(m: &Module<'_>) -> PyResult<()> {
    export!(m, run_session, _error)
}

#[cfg(test)]
mod tests;
