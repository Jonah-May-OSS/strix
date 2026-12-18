use super::*;

const LINK: &str = "@stripe/link-cli@0.13.1";
const MPPX: &str = "mppx@0.8.17";
const APPROVAL_TIMEOUT: i32 = 600;
const STEP_TIMEOUT: i32 = 300;

fn context<'p, T>(manager: &Obj<'p>, f: impl FnOnce(Obj<'p>) -> PyResult<T>) -> PyResult<T> {
    let py = manager.py();
    let value = manager.call_method0("__enter__")?;
    let result = f(value);
    manager.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
    result
}

fn environment(py: Python<'_>) -> PyResult<Obj<'_>> {
    let env = py
        .import("strix.utils.local_policy")?
        .call_method1("process_environment", ("wallet",))?;
    for name in ["NO_PROXY", "no_proxy"] {
        let raw = field(&env, name)?;
        let mut entries = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        for host in ["127.0.0.1", "localhost", "::1"] {
            if !entries
                .iter()
                .any(|s| s.trim_matches(['[', ']']).eq_ignore_ascii_case(host))
            {
                entries.push(host);
            }
        }
        env.set_item(name, entries.join(","))?;
    }
    Ok(env)
}

// Never use the current project's npm configuration or run package lifecycle scripts.
fn isolated<'p, T>(
    py: Python<'p>,
    npx: &str,
    run: impl FnOnce(Vec<String>, Obj<'p>, Obj<'p>) -> PyResult<T>,
) -> PyResult<T> {
    let manager = py.import("tempfile")?.call_method(
        "TemporaryDirectory",
        (),
        Some(&kw!(py,"prefix"=>"strix-wallet-")),
    )?;
    context(&manager, |dir| {
        let root = py.import("pathlib")?.call_method1("Path", (dir,))?;
        let mut prefix = vec![
            npx.into(),
            "--yes".into(),
            "--registry=https://registry.npmjs.org".into(),
            "--ignore-scripts".into(),
        ];
        for name in ["user", "global"] {
            let path = root.call_method1("joinpath", (format!("{name}.npmrc"),))?;
            path.call_method("touch", (), Some(&kw!(py,"mode"=>0o600)))?;
            prefix.push(format!("--{name}config={path}"));
        }
        let cache = private_path(py, "wallet-npm-cache")?;
        cache.call_method(
            "mkdir",
            (),
            Some(&kw!(py,"mode"=>0o700,"parents"=>true,"exist_ok"=>true)),
        )?;
        prefix.push(format!("--cache={cache}"));
        run(prefix, root, environment(py)?)
    })
}

#[pyfunction(pass_module,signature=(npx,arguments,*,capture_output,timeout=None))]
pub(super) fn _run_link_cli<'p>(
    m: &Module<'p>,
    npx: &str,
    arguments: Vec<String>,
    capture_output: bool,
    timeout: Option<f64>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    isolated(py, npx, |mut cmd, root, env| {
        cmd.push(LINK.into());
        cmd.extend(arguments);
        let opts = kw!(py,"check"=>false,"capture_output"=>capture_output,"text"=>true,"env"=>env,"cwd"=>root,"timeout"=>timeout);
        m.call_method("_run_wallet_command", (cmd,), Some(&opts))
    })
}

fn invoke<'p>(
    m: &Module<'p>,
    cmd: Vec<String>,
    root: &Obj<'p>,
    env: &Obj<'p>,
    capture: bool,
    timeout: i32,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let opts = kw!(py,"check"=>false,"capture_output"=>capture,"text"=>true,"env"=>env,"cwd"=>root,"timeout"=>timeout);
    match m.call_method("_run_wallet_command", (&cmd,), Some(&opts)) {
        Err(e) if e.is_instance(py, &py.import("subprocess")?.getattr("TimeoutExpired")?) => {
            let value = e.value(py).getattr("stdout")?;
            let stdout = if value.is_none() {
                String::new()
            } else if value.is_instance_of::<PyBytes>() {
                value
                    .call_method1("decode", ("utf-8", "replace"))?
                    .extract()?
            } else {
                text(&value)?
            };
            let stderr = format!("The wallet step did not complete within {timeout} seconds.");
            py.import("subprocess")?
                .call_method1("CompletedProcess", (cmd, 1, stdout, stderr))
        }
        other => other,
    }
}

#[pyfunction]
pub(super) fn _payment_context(body: &Obj<'_>) -> PyResult<String> {
    Ok(format!("Strix scan credits. The Strix command line interface asks to buy {} scan credit(s) for the selected Strix workspace on app.strix.ai. Strix spends the credits on managed penetration test scans that the user starts.",get(body,"credits")?))
}

#[pyfunction(pass_module,signature=(console,npx_prefix,wallet_url,body,body_json,wallet_env,wallet_root,*,quiet))]
#[allow(clippy::too_many_arguments)]
pub(super) fn _run_link_wallet_flow<'p>(
    m: &Module<'p>,
    console: &Obj<'p>,
    npx_prefix: Vec<String>,
    wallet_url: &str,
    body: &Obj<'p>,
    body_json: &str,
    wallet_env: &Obj<'p>,
    wallet_root: &Obj<'p>,
    quiet: bool,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let step = |args: &[&str], message: &str, timeout: i32| -> PyResult<Obj<'p>> {
        let mut cmd = npx_prefix.clone();
        cmd.push(LINK.into());
        cmd.extend(args.iter().map(|s| s.to_string()));
        let run = || invoke(m, cmd, wallet_root, wallet_env, true, timeout);
        if quiet {
            run()
        } else {
            context(&console.call_method1("status", (message,))?, |_| run())
        }
    };
    let created = step(
        &[
            "mpp",
            "pay",
            wallet_url,
            "--method",
            "POST",
            "--data",
            body_json,
            "--context",
            &_payment_context(body)?,
            "--format",
            "json",
        ],
        "Starting the Stripe Link wallet…",
        STEP_TIMEOUT,
    )?;
    let pending = get(&_spend_status(m, &created.getattr("stdout")?)?, "pending")?;
    if pending.is_none() {
        return Ok(created);
    }
    let id = pending.get_item(0)?.extract::<String>()?;
    let url = pending.get_item(1)?.extract::<String>()?;
    if !quiet {
        say(
            console,
            &format!(
                "[yellow]Approve the payment in the Link app:[/] {}",
                mark(py, &url)?
            ),
        )?;
        if tty(py, "stdin")? && tty(py, "stdout")? && url.starts_with("https://") {
            browser(py, &url)?;
        }
    }
    let polled = step(
        &[
            "spend-request",
            "retrieve",
            &id,
            "--interval",
            "2",
            "--max-attempts",
            "150",
            "--format",
            "jsonl",
        ],
        "Waiting for the approval in the Link app…",
        APPROVAL_TIMEOUT,
    )?;
    if !get(&_spend_status(m, &polled.getattr("stdout")?)?, "status")?.eq("approved")? {
        return Ok(polled);
    }
    step(
        &[
            "mpp",
            "pay",
            wallet_url,
            "--spend-request-id",
            &id,
            "--method",
            "POST",
            "--data",
            body_json,
            "--format",
            "json",
        ],
        "Completing the payment…",
        STEP_TIMEOUT,
    )
}

pub(super) struct Client<'p> {
    pub console: Obj<'p>,
    pub args: Obj<'p>,
    pub body: Obj<'p>,
    pub token: Obj<'p>,
    pub json: bool,
}

impl<'p> Client<'p> {
    pub fn run(
        &self,
        m: &Module<'p>,
        npx: &str,
        method: &Obj<'p>,
        link: bool,
    ) -> PyResult<(Obj<'p>, Bound<'p, PyList>)> {
        let py = m.py();
        let h = http(py)?;
        let upstream = format!("{}/api/v1/billing/topup", h.call_method0("app_url")?);
        let body_json = py
            .import("json")?
            .call_method1("dumps", (&self.body,))?
            .extract::<String>()?;
        let responses = PyList::empty(py);
        let process = isolated(py, npx, |mut cmd, root, env| {
            let workspace = h.call_method(
                "expected_workspace_id",
                (),
                Some(&kw!(py,"token_override"=>!self.token.is_none())),
            )?;
            let opts = kw!(py,"upstream_url"=>upstream,"api_token"=>h.call_method1("api_token",(&self.token,))?,"workspace_id"=>workspace,"expected_body"=>PyBytes::new(py,body_json.as_bytes()),"timeout"=>attr(&self.args,"timeout")?,"response_observer"=>responses.getattr("append")?);
            let bridge = py
                .import("strix.interface.cloud.payment_proxy")?
                .call_method("wallet_payment_bridge", (), Some(&opts))?;
            context(&bridge, |url| {
                let url = url.extract::<String>()?;
                if link {
                    return _run_link_wallet_flow(
                        m,
                        &self.console,
                        cmd,
                        &url,
                        &self.body,
                        &body_json,
                        &env,
                        &root,
                        self.json,
                    );
                }
                cmd.extend([MPPX.into(), url, "--fail".into(), "-J".into(), body_json]);
                if method.is_truthy()? {
                    cmd.extend(["-M".into(), format!("paymentMethod={method}")]);
                }
                invoke(m, cmd, &root, &env, self.json, APPROVAL_TIMEOUT)
            })
        })?;
        Ok((process, responses))
    }
}
