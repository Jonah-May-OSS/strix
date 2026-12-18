#[macro_use]
#[path = "../../shared/api.rs"]
mod api;
use api::*;

mod options;
const USAGE: &str =
    "Usage:\n  strix auth login chatgpt [--manual]\n  strix auth status\n  strix auth logout";

fn codex(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.config.codex")
}
fn fail(py: Python<'_>, kind: &str, reason: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        codex(py)?.call_method1("CodexAuthError", (kind, reason))?,
    ))
}

#[pyfunction(signature=(code,returned_state,verifier,expected_state,*,require_state))]
fn _finish<'p>(
    py: Python<'p>,
    code: Option<&str>,
    returned_state: Option<&str>,
    verifier: &str,
    expected_state: &str,
    require_state: bool,
) -> PyResult<Obj<'p>> {
    let Some(code) = code.filter(|s| !s.is_empty()) else {
        return Err(fail(
            py,
            "no_code",
            "no authorization code found in the redirect",
        )?);
    };
    if require_state && returned_state.is_none() {
        return Err(fail(
            py,
            "state_mismatch",
            "missing state in callback; possible CSRF",
        )?);
    }
    if returned_state.is_some_and(|s| s != expected_state) {
        return Err(fail(
            py,
            "state_mismatch",
            "state did not match; possible CSRF",
        )?);
    }
    codex(py)?.call_method1("exchange_code", (code, verifier))
}

#[pyfunction(pass_module)]
fn _render_callback_html(m: &Module<'_>) -> PyResult<String> {
    match m.call_method1("local_policy", ("callback_page",)) {
        Ok(html) => text(&html),
        Err(e) if e.is_instance_of::<PyOSError>(m.py()) => Ok(
            "<!doctype html><title>Strix</title>Return to your terminal to check sign-in.".into(),
        ),
        Err(e) => Err(e),
    }
}

#[pyfunction(signature=(*_args))]
fn silent(_args: &Bound<'_, pyo3::types::PyTuple>) {}

#[pyfunction]
fn callback(handler: &Obj<'_>) -> PyResult<()> {
    let py = handler.py();
    let urls = py.import("urllib.parse")?;
    let parsed = urls.call_method1("urlparse", (handler.getattr("path")?,))?;
    if !parsed
        .getattr("path")?
        .eq(codex(py)?.getattr("CALLBACK_PATH")?)?
    {
        handler.call_method1("send_response", (404,))?;
        handler.call_method0("end_headers")?;
        return Ok(());
    }
    let query = urls.call_method1("parse_qs", (parsed.getattr("query")?,))?;
    let first = |key: &str| -> PyResult<Option<String>> {
        let values = get(&query, key)?;
        if values.is_truthy()? {
            values.get_item(0)?.extract()
        } else {
            Ok(None)
        }
    };
    let error = first("error_description")?.or(first("error")?);
    let holder = handler.getattr("holder")?;
    if !holder.is_truthy()? {
        holder.set_item("result", (first("code")?, first("state")?, error))?;
    }
    let html = _render_callback_html(&py.import("strix.interface.auth_cli")?)?;
    handler.call_method1("send_response", (200,))?;
    handler.call_method1("send_header", ("Content-Type", "text/html; charset=utf-8"))?;
    handler.call_method1("send_header", ("Content-Length", html.len().to_string()))?;
    handler.call_method0("end_headers")?;
    handler
        .getattr("wfile")?
        .call_method1("write", (PyBytes::new(py, html.as_bytes()),))?;
    handler.getattr("event")?.call_method0("set")?;
    Ok(())
}

struct Listener<'p> {
    server: Obj<'p>,
    event: Obj<'p>,
    holder: Map<'p>,
}
impl Drop for Listener<'_> {
    fn drop(&mut self) {
        let _ = self.server.call_method0("shutdown");
        let _ = self.server.call_method0("server_close");
    }
}

fn listen<'p>(m: &Module<'p>) -> PyResult<Option<Listener<'p>>> {
    let py = m.py();
    let http = py.import("http.server")?;
    let threading = py.import("threading")?;
    let event = threading.call_method0("Event")?;
    let holder = PyDict::new(py);
    let bind = py.import("functools")?.getattr("partialmethod")?;
    let methods = kw!(py,"event"=>&event,"holder"=>&holder,"log_message"=>bind.call1((wrap_pyfunction!(silent,m)?,))?,"do_GET"=>bind.call1((wrap_pyfunction!(callback,m)?,))?);
    let handler = py.import("builtins")?.call_method1(
        "type",
        (
            "Handler",
            (http.getattr("BaseHTTPRequestHandler")?,),
            methods,
        ),
    )?;
    let server = match http.call_method1(
        "HTTPServer",
        (("127.0.0.1", codex(py)?.getattr("CALLBACK_PORT")?), handler),
    ) {
        Err(e) if e.is_instance_of::<PyOSError>(py) => return Ok(None),
        other => other?,
    };
    let thread = threading.call_method(
        "Thread",
        (),
        Some(&kw!(py,"target"=>server.getattr("serve_forever")?,"daemon"=>true)),
    )?;
    thread.call_method0("start")?;
    Ok(Some(Listener {
        server,
        event,
        holder,
    }))
}

#[pyfunction(pass_module,signature=(console,authorize_url,verifier,state,*,manual))]
fn _run_oauth_flow<'p>(
    m: &Module<'p>,
    console: &Obj<'p>,
    authorize_url: &str,
    verifier: &str,
    state: &str,
    manual: bool,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let server = if manual { None } else { listen(m)? };
    say(console, "Open this URL in your browser to authorize:")?;
    let url = clean(&PyString::new(py, authorize_url))?;
    let display =
        py.import("rich.text")?
            .call_method("Text", (url,), Some(&kw!(py,"style"=>"cyan")))?;
    console.call_method1("print", (display,))?;
    say(console, "")?;
    if !manual {
        browser(py, authorize_url)?;
    }
    if let Some(listener) = server {
        say(console, "[dim]Waiting for you to finish signing in…[/]")?;
        let arrived = listener.event.call_method1("wait", (300,))?.is_truthy()?;
        let result = listener.holder.get_item("result")?;
        drop(listener);
        if arrived {
            let Some(result) = result else {
                return Err(fail(py, "no_code", "missing callback")?);
            };
            let (code, returned, error) =
                result.extract::<(Option<String>, Option<String>, Option<String>)>()?;
            if let Some(msg) = error.filter(|s| !s.is_empty()) {
                return Err(fail(py, "oauth_error", &msg)?);
            }
            return _finish(
                py,
                code.as_deref(),
                returned.as_deref(),
                verifier,
                state,
                true,
            );
        }
        say(
            console,
            "[yellow]Timed out waiting for the browser. Falling back to manual paste.[/]",
        )?;
    }
    say(console, "")?;
    let pasted = match input(console, "Paste the full redirect URL (or code#state): ") {
        Err(e) if e.is_instance_of::<PyEOFError>(py) => {
            return Err(fail(py, "no_input", "no redirect URL provided")?)
        }
        other => other?,
    };
    let (code, returned) = codex(py)?
        .call_method1("parse_redirect_input", (pasted,))?
        .extract::<(Option<String>, Option<String>)>()?;
    _finish(
        py,
        code.as_deref(),
        returned.as_deref(),
        verifier,
        state,
        false,
    )
}

fn panel(c: &Obj<'_>, error: Option<String>) -> PyResult<i32> {
    let py = c.py();
    let content = py.import("rich.text")?.call_method0("Text")?;
    let border = if let Some(message) = &error {
        content.call_method1("append", ("SIGN-IN FAILED", "bold red"))?;
        content.call_method1("append", (format!("\n\n{message}"), "white"))?;
        "red"
    } else {
        for (value, style) in [
            ("Signed in with your ChatGPT subscription", "bold #22c55e"),
            ("\n\nSet ", "white"),
            ("STRIX_LLM", "bold white"),
            (" to a ", "white"),
            ("chatgpt/", "bold cyan"),
            (" model (e.g. ", "white"),
            ("chatgpt/gpt-5.4", "bold cyan"),
            (
                ") — runs are billed to your ChatGPT plan.\n\nRun a scan as usual, e.g. ",
                "white",
            ),
            ("strix --target https://example.com", "bold cyan"),
        ] {
            content.call_method1("append", (value, style))?;
        }
        "#22c55e"
    };
    say(c, "")?;
    let opts = kw!(py,"title"=>"[bold white]STRIX","title_align"=>"left","border_style"=>border,"padding"=>(1,2));
    c.call_method1(
        "print",
        (py.import("rich.panel")?
            .call_method("Panel", (content,), Some(&opts))?,),
    )?;
    if error.is_none() {
        say(c, "")?;
    }
    Ok(i32::from(error.is_some()))
}

fn login(m: &Module<'_>, c: &Obj<'_>, rest: &[String]) -> PyResult<i32> {
    let py = m.py();
    let parser = py.import("argparse")?.call_method(
        "ArgumentParser",
        (),
        Some(&kw!(py,"prog"=>"strix auth login")),
    )?;
    options::login(&parser)?;
    let args = match parser.call_method1("parse_args", (rest.to_vec(),)) {
        Err(e) if e.is_instance_of::<PySystemExit>(py) => {
            return Ok(e
                .value(py)
                .getattr("code")?
                .extract::<i32>()
                .ok()
                .filter(|i| *i != 0)
                .unwrap_or(2))
        }
        other => other?,
    };
    let provider = args.getattr("provider")?;
    if !m
        .getattr("_ACCEPTED_PROVIDERS")?
        .contains(provider.call_method0("lower")?)?
    {
        say(c,&format!("[red]Unsupported provider:[/] {}. Only 'chatgpt' (ChatGPT subscription) is supported.",markup(&provider)?))?;
        return Ok(2);
    }
    let sdk = codex(py)?;
    let pair = sdk.call_method0("generate_pkce")?;
    let state = sdk.call_method0("create_state")?;
    let url = sdk.call_method1("build_authorize_url", (pair.get_item(1)?, &state))?;
    for line in [
        "",
        "[bold]Signing in with ChatGPT[/] [dim](provider: chatgpt)[/]",
        "[dim]This uses your ChatGPT Plus/Pro plan for inference instead of a metered API key.[/]",
        "",
    ] {
        say(c, line)?;
    }
    let result = m.call_method(
        "_run_oauth_flow",
        (c, url, pair.get_item(0)?, state),
        Some(&kw!(py,"manual"=>args.getattr("manual")?)),
    );
    match result {
        Err(e) if e.is_instance(py, &sdk.getattr("CodexAuthError")?) => {
            panel(c, Some(clean(e.value(py))?))
        }
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => {
            say(c, "\n[yellow]Sign-in cancelled.[/]")?;
            Ok(130)
        }
        other => {
            sdk.call_method1("save_record", (other?,))?;
            panel(c, None)
        }
    }
}

#[pyfunction(pass_module)]
fn run_auth(m: &Module<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let c = console(py)?;
    let sdk = codex(py)?;
    match argv.first().map(String::as_str).unwrap_or("login") {
        "-h" | "--help" | "help" => say(&c, USAGE)?,
        "login" => return login(m, &c, argv.get(1..).unwrap_or_default()),
        "logout" => {
            sdk.call_method0("logout")?;
            say(
                &c,
                "[green]Signed out.[/] Stored subscription credentials removed.",
            )?;
        }
        "status" => {
            let record = sdk.call_method0("read_record")?;
            if record.is_none() {
                say(
                    &c,
                    "[yellow]Not signed in.[/] Run [cyan]strix auth login chatgpt[/] to sign in.",
                )?;
                return Ok(1);
            }
            let model = py
                .import("strix.config")?
                .call_method0("load_settings")?
                .getattr("llm")?
                .getattr("model")?;
            say(&c, "[green]Signed in[/] with a ChatGPT subscription.")?;
            say(
                &c,
                &format!(
                    "  Account: [bold]{}[/]",
                    markup(&get(&record, "account_id")?)?
                ),
            )?;
            if sdk
                .call_method1("subscription_model", (&model,))?
                .is_truthy()?
            {
                say(
                    &c,
                    &format!(
                        "  Runs use the subscription (STRIX_LLM=[bold]{}[/]).",
                        markup(&model)?
                    ),
                )?;
            } else {
                say(&c,"  [yellow]Note:[/] set [cyan]STRIX_LLM[/] to e.g. [cyan]chatgpt/gpt-5.4[/] to run on the subscription.")?;
            }
        }
        other => {
            say(
                &c,
                &format!("[red]Unknown auth command:[/] {}\n", mark(py, other)?),
            )?;
            say(&c, USAGE)?;
            return Ok(2);
        }
    }
    Ok(0)
}

#[pymodule(gil_used = true)]
fn auth_cli(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("LOGIN_PROVIDER", "chatgpt")?;
    let aliases = vec![
        "chatgpt".to_string(),
        codex(py)?.getattr("PROVIDER")?.extract::<String>()?,
    ];
    m.add(
        "_ACCEPTED_PROVIDERS",
        py.import("builtins")?
            .call_method1("frozenset", (aliases,))?,
    )?;
    m.add(
        "local_policy",
        py.import("strix.utils.local_policy")?
            .getattr("local_policy")?,
    )?;
    m.add_function(wrap_pyfunction!(run_auth, m)?)?;
    m.add_function(wrap_pyfunction!(_finish, m)?)?;
    m.add_function(wrap_pyfunction!(_run_oauth_flow, m)?)?;
    m.add_function(wrap_pyfunction!(_render_callback_html, m)?)?;
    // PyO3 appends every add_function to __all__ during registration.
    m.setattr("__all__", ["run_auth"])
}

#[cfg(test)]
mod tests;
