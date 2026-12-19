#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

mod wallet;
use wallet::{_payment_context, _run_link_cli, _run_link_wallet_flow, Client};
const PAYMENT: i32 = 5;

fn policy<'p>(m: &Module<'p>, data: Map<'p>) -> PyResult<Obj<'p>> {
    m.call_method("local_policy", ("wallet",), Some(&kw!(m.py(),"data"=>data)))
}

fn subprocess_failure(py: Python<'_>, e: &PyErr) -> PyResult<bool> {
    Ok(e.is_instance_of::<PyOSError>(py)
        || e.is_instance(py, &py.import("subprocess")?.getattr("SubprocessError")?))
}

#[pyfunction]
fn _mppx_wallet_configured(py: Python<'_>) -> PyResult<bool> {
    Ok(env(py, "MPPX_ACCOUNT")?.is_truthy()? || env(py, "MPPX_STRIPE_SECRET_KEY")?.is_truthy()?)
}

#[pyfunction(pass_module)]
fn _link_wallet_authenticated(m: &Module<'_>, npx: &str) -> PyResult<bool> {
    let py = m.py();
    let check = || -> PyResult<bool> {
        let result = m.call_method(
            "_run_link_cli",
            (npx, vec!["auth", "status", "--format", "json"]),
            Some(&kw!(py,"capture_output"=>true,"timeout"=>300)),
        )?;
        let stdout = result
            .getattr("stdout")?
            .extract::<Option<String>>()?
            .unwrap_or_default();
        let connected = policy(m, kw!(py,"kind"=>"connected","text"=>stdout))?;
        Ok(connected.extract::<bool>().unwrap_or(false))
    };
    match check() {
        Err(e) if subprocess_failure(py, &e)? => Ok(false),
        other => other,
    }
}

#[pyfunction(pass_module,signature=(console,npx,*,as_json))]
fn _prepare_link_wallet(
    m: &Module<'_>,
    console: &Obj<'_>,
    npx: &str,
    as_json: bool,
) -> PyResult<Option<&'static str>> {
    const MANUAL:&str="Payment needs a Stripe Link wallet. Run `strix cloud billing topup` in an interactive terminal to connect one, or set up the wallet at https://link.com/agents. For a browser checkout instead, run `strix cloud billing subscribe --plan strix_top_up`.";
    let py = m.py();
    let connected = || {
        m.call_method1("_link_wallet_authenticated", (npx,))?
            .is_truthy()
    };
    if connected()? {
        return Ok(None);
    }
    if as_json || !tty(py, "stdin")? || !tty(py, "stdout")? {
        return Ok(Some(MANUAL));
    }
    say(console,"[yellow]No Stripe Link wallet is connected.[/] Strix starts the Link sign-in now. Approve the connection in the Link app, then Strix continues the payment. The user approves every payment in the Link app.")?;
    let args = vec![
        "auth",
        "login",
        "--client-name",
        "Strix CLI",
        "--interval",
        "3",
        "--timeout",
        "300",
    ];
    if let Err(e) = m.call_method(
        "_run_link_cli",
        (npx, args),
        Some(&kw!(py,"capture_output"=>false,"timeout"=>330)),
    ) {
        if subprocess_failure(py, &e)? {
            return Ok(Some(MANUAL));
        }
        return Err(e);
    }
    Ok((!connected()?).then_some(MANUAL))
}

#[pyfunction(pass_module)]
fn _spend_status<'p>(m: &Module<'p>, stdout: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let value = stdout.extract::<Option<String>>()?.unwrap_or_default();
    match policy(m, kw!(py,"kind"=>"status","text"=>value)) {
        Err(e) if e.is_instance_of::<PyOSError>(py) => Ok(PyDict::new(py).into_any()),
        other => other,
    }
}

fn diagnostic<'p>(m: &Module<'p>, value: &str) -> PyResult<Obj<'p>> {
    let py = m.py();
    match policy(m, kw!(py,"kind"=>"diagnostic","text"=>value)) {
        Err(e) if e.is_instance_of::<PyOSError>(py) => Ok(
            kw!(py,"detail"=>"Wallet diagnostics unavailable","json"=>false,"valid"=>false)
                .into_any(),
        ),
        other => other,
    }
}

#[pyfunction(pass_module)]
fn _wallet_detail(m: &Module<'_>, value: &str) -> PyResult<String> {
    text(&diagnostic(m, value)?.get_item("detail")?)
}

// Only responses observed by the trusted host can prove payment.
fn receipt<'p>(m: &Module<'p>, responses: &Bound<'p, PyList>) -> PyResult<Option<Obj<'p>>> {
    if responses.is_empty() {
        return Ok(None);
    }
    let py = m.py();
    let records = PyList::empty(py);
    for response in responses.iter() {
        let body = response.getattr("body")?;
        if let Ok(data) = std::str::from_utf8(body.cast::<PyBytes>()?.as_bytes()) {
            records.append((
                response.getattr("status_code")?,
                data.strip_prefix('\u{feff}').unwrap_or(data),
            ))?;
        }
    }
    match policy(m, kw!(py,"kind"=>"receipt","responses"=>records)) {
        Ok(v) => Ok(v.is_instance_of::<PyDict>().then_some(v)),
        Err(e) if e.is_instance_of::<PyOSError>(py) => Ok(None),
        Err(e) => Err(e),
    }
}

fn unconfirmed(m: &Module<'_>, c: &Obj<'_>, result: &Obj<'_>, json: bool) -> PyResult<i32> {
    let py = m.py();
    let stream = |key: &str| -> PyResult<String> {
        let value = attr(result, key)?;
        if !value.is_truthy()? {
            return Ok(String::new());
        }
        Ok(text(&value)?.trim().to_owned())
    };
    let stdout = stream("stdout")?;
    let stderr = stream("stderr")?;
    let output = if stderr.is_empty() { &stdout } else { &stderr };
    if !json {
        say(c,"[yellow]The wallet exited without a confirmed receipt. The payment outcome is unknown; run `strix cloud billing credits` before retrying.[/]")?;
        let detail = _wallet_detail(m, output)?;
        if !detail.is_empty() {
            c.call_method(
                "print",
                (format!("Wallet output: {detail}"),),
                Some(&kw!(py,"style"=>"dim","markup"=>false)),
            )?;
        }
        return Ok(PAYMENT);
    }
    let code = result.getattr("returncode")?.extract::<i32>()?;
    let data = kw!(py,"payment_outcome_unknown"=>true);
    if code != 0 {
        data.set_item("error","The wallet exited without a confirmed receipt. The payment outcome is unknown; run `strix cloud billing credits` and check the balance before retrying.")?;
        let fallback = format!("Wallet client exited with status {code}.");
        data.set_item(
            "detail",
            _wallet_detail(m, if output.is_empty() { &fallback } else { output })?,
        )?;
        data.set_item("wallet_exit_code", code)?;
    } else {
        let diag = diagnostic(m, &stdout)?;
        if !diag.get_item("json")?.is_truthy()? {
            data.set_item("error","The wallet reported success but did not return JSON. Check the credit balance before retrying payment.")?;
            let raw = if !stdout.is_empty() {
                &stdout
            } else if !stderr.is_empty() {
                &stderr
            } else {
                "No wallet output was returned."
            };
            data.set_item("detail", _wallet_detail(m, raw)?)?;
        } else {
            let error = if !diag.get_item("valid")?.is_truthy()? {
                "The wallet returned an invalid top-up receipt. Check the credit balance before retrying payment."
            } else {
                "The wallet returned a receipt, but the Strix billing endpoint did not confirm it. Check the credit balance before retrying payment."
            };
            data.set_item("error", error)?;
            data.set_item("detail", diag.get_item("detail")?)?;
        }
    }
    emit(c, &data, true)?;
    Ok(PAYMENT)
}

#[pyfunction(pass_module,signature=(console,args,body,*,as_json,token))]
fn run_topup<'p>(
    m: &Module<'p>,
    console: &Obj<'p>,
    args: &Obj<'p>,
    body: &Obj<'p>,
    as_json: bool,
    token: &Obj<'p>,
) -> PyResult<i32> {
    let py = m.py();
    let h = http(py)?;
    let response = h.call_method(
        "request",
        ("POST", "/billing/topup"),
        Some(&kw!(py,"token"=>token,"body"=>body)),
    )?;
    if !response.getattr("status_code")?.eq(402)? {
        emit(console, &h.call_method1("check", (response,))?, as_json)?;
        return Ok(0);
    }
    let challenge = h.call_method1("parsed", (response,))?;
    let denied = |message: &str| -> PyResult<i32> {
        let data = kw!(py,"error"=>message,"challenge"=>&challenge);
        emit(console, &data, as_json)?;
        Ok(PAYMENT)
    };
    if attr(args, "no_pay")?.is_truthy()? {
        return denied("Payment required");
    }
    if !attr(args, "yes")?.is_truthy()? {
        if as_json || !tty(py, "stdin")? || !tty(py, "stdout")? {
            return denied("Payment requires explicit approval in non-interactive mode. Review the challenge, then re-run with --yes to authorize payment.");
        }
        let answer = input(
            console,
            &format!("Buy {} credit(s) now? [y/N]: ", get(body, "credits")?),
        )?;
        if !matches!(answer.to_lowercase().as_str(), "y" | "yes") {
            say(console, "[yellow]Payment cancelled.[/]")?;
            return Ok(PAYMENT);
        }
    }
    let Some(npx) = py
        .import("shutil")?
        .call_method1("which", ("npx",))?
        .extract::<Option<String>>()?
    else {
        let msg="Payment requires a wallet client. Install Node.js and run the command again, or pay the challenge with an MPP wallet client.";
        if as_json {
            return denied(msg);
        }
        emit(console, &challenge, false)?;
        say(console, &format!("[yellow]Payment required.[/] {msg}"))?;
        return Ok(PAYMENT);
    };
    let mut method = attr(args, "payment_method")?;
    if !method.is_truthy()? {
        method = env(py, "MPPX_STRIPE_PAYMENT_METHOD")?;
    }
    let link = method.is_none() && !_mppx_wallet_configured(py)?;
    if link {
        if let Some(message) = _prepare_link_wallet(m, console, &npx, as_json)? {
            return denied(message);
        }
    }
    let client = Client {
        console: console.clone(),
        args: args.clone(),
        body: body.clone(),
        token: token.clone(),
        json: as_json,
    };
    let (process, responses) = match client.run(m, &npx, &method, link) {
        Err(e) if e.is_instance_of::<PyKeyboardInterrupt>(py) => {
            let data = kw!(py,"error"=>"Payment was interrupted after the wallet started. The outcome is unknown; run `strix cloud billing credits` and check the balance before retrying.","interrupted"=>true,"payment_outcome_unknown"=>true);
            emit(console, &data, as_json)?;
            return Ok(130);
        }
        Err(e) if e.is_instance_of::<PyOSError>(py) => {
            return denied("Could not start the wallet client securely.")
        }
        other => other?,
    };
    if let Some(record) = receipt(m, &responses)? {
        emit(console, &record, as_json)?;
        return Ok(0);
    }
    unconfirmed(m, console, &process, as_json)
}

#[pymodule(gil_used = true)]
fn billing(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add(
        "_run_wallet_command",
        py.import("subprocess")?.getattr("run")?,
    )?;
    m.add(
        "local_policy",
        py.import("strix.utils.local_policy")?
            .getattr("local_policy")?,
    )?;
    export!(
        m,
        run_topup,
        _run_link_cli,
        _run_link_wallet_flow,
        _prepare_link_wallet,
        _link_wallet_authenticated,
        _mppx_wallet_configured,
        _payment_context,
        _wallet_detail,
        _spend_status
    )
}

#[cfg(test)]
mod tests;
