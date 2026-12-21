//! Shared grammar for table-driven resource commands.
use super::api::*;

type Resolution<'py> = Option<(Obj<'py>, Vec<String>)>;

#[pyfunction]
pub(super) fn resolve<'p>(
    py: Python<'p>,
    group: &str,
    tokens: Vec<String>,
) -> PyResult<Resolution<'p>> {
    let spec = py.import("strix.interface.cloud.spec")?;
    let commands = get(&spec.getattr("SPEC")?, group)?;
    if commands.is_none() {
        return Ok(None);
    }
    for len in (1..=tokens.len().min(2)).rev() {
        let name = tokens[..len].join(" ");
        if commands.contains(&name)? {
            return Ok(Some((commands.get_item(name)?, tokens[len..].to_vec())));
        }
    }
    if tokens.first().is_none_or(|s| s.starts_with('-')) {
        let default = get(&spec.getattr("DEFAULT_VERBS")?, group)?;
        if !default.is_none() {
            return Ok(Some((commands.get_item(default)?, tokens)));
        }
    }
    Ok(None)
}

fn flag(param: &Obj<'_>) -> PyResult<String> {
    let flag = param.getattr("flag")?;
    let label = if flag.is_truthy()? {
        text(&flag)?
    } else {
        text(&param.getattr("name")?)?.replace('_', "-")
    };
    Ok(format!("--{label}"))
}

fn usage(py: Python<'_>, message: &str) -> PyResult<PyErr> {
    let h = http(py)?;
    Ok(PyErr::from_value(h.call_method(
        "CloudError",
        (message,),
        Some(&kw!(py,"exit_code"=>h.getattr("EXIT_USAGE")?)),
    )?))
}

#[pyfunction]
pub(super) fn validate_body(cmd: &Obj<'_>, body: &Obj<'_>) -> PyResult<()> {
    let py = cmd.py();
    let mut missing = Vec::new();
    for param in cmd.getattr("body")?.try_iter()? {
        let param = param?;
        if param.getattr("required")?.is_truthy()?
            && get(body, &text(&param.getattr("name")?)?)?.is_none()
        {
            missing.push(flag(&param)?);
        }
    }
    if !missing.is_empty() {
        return Err(usage(py,&format!("missing required request field(s): {}. Supply them as options or with --data @file/-.",missing.join(", ")))?);
    }
    if cmd.getattr("method")?.eq("POST")?
        && cmd.getattr("path")?.eq("/tokens")?
        && !get(body, "expires_at")?.is_none()
        && !get(body, "expires_in_days")?.is_none()
    {
        return Err(usage(
            py,
            "--expires-at and --expires-in-days are mutually exclusive.",
        )?);
    }
    Ok(())
}

#[pyfunction]
pub(super) fn collect<'p>(args: &Obj<'p>, params: &Obj<'p>) -> PyResult<Map<'p>> {
    let py = args.py();
    let values = PyDict::new(py);
    for param in params.try_iter()? {
        let param = param?;
        let name = text(&param.getattr("name")?)?;
        let mut value = attr(args, &name)?;
        if value.is_none() {
            continue;
        }
        let kind = text(&param.getattr("kind")?)?;
        if matches!(kind.as_str(), "json" | "json-list") && value.is_instance_of::<PyString>() {
            value = match py.import("json")?.call_method1("loads", (value,)) {
                Err(e) if e.is_instance_of::<PyValueError>(py) => {
                    let err = usage(py, &format!("--{} must be JSON", name.replace('_', "-")))?;
                    err.set_cause(py, Some(e));
                    return Err(err);
                }
                result => result?,
            };
        }
        if kind == "json-list" && !value.is_instance_of::<PyList>() {
            return Err(usage(
                py,
                &format!("--{} must be a JSON array", name.replace('_', "-")),
            )?);
        }
        values.set_item(name, value)?;
    }
    Ok(values)
}

fn parameter(parser: &Obj<'_>, param: &Obj<'_>, query: bool) -> PyResult<()> {
    let py = parser.py();
    // Body fields can also come from --data. Validate after merging.
    let opts = kw!(py,"dest"=>param.getattr("name")?, "default"=>py.None(),
        "required"=>query && param.getattr("required")?.is_truthy()?, "help"=>param.getattr("help")?);
    match text(&param.getattr("kind")?)?.as_str() {
        "bool" => opts.set_item(
            "action",
            py.import("argparse")?.getattr("BooleanOptionalAction")?,
        )?,
        "list" => opts.set_item("nargs", "+")?,
        kind @ ("int" | "float") => opts.set_item("type", py.import("builtins")?.getattr(kind)?)?,
        _ => {}
    }
    parser.call_method("add_argument", (flag(param)?,), Some(&opts))?;
    Ok(())
}

fn switch(parser: &Obj<'_>, name: &str, help: &str) -> PyResult<()> {
    let opts = kw!(parser.py(),"action"=>"store_true","help"=>help);
    parser.call_method("add_argument", (name,), Some(&opts))?;
    Ok(())
}

fn option(
    parser: &Obj<'_>,
    name: &str,
    metavar: &str,
    help: &str,
    timeout: Option<f64>,
) -> PyResult<()> {
    let py = parser.py();
    let opts = kw!(py,"default"=>timeout,"help"=>help);
    if !metavar.is_empty() {
        opts.set_item("metavar", metavar)?;
    }
    if metavar == "SECONDS" {
        opts.set_item(
            "type",
            py.import("strix.interface")?
                .getattr("cloud_policy")?
                .getattr("_positive_seconds")?,
        )?;
    }
    parser.call_method("add_argument", (name,), Some(&opts))?;
    Ok(())
}

#[pyfunction]
pub(super) fn common_parser<'p>(
    group: &str,
    verb_label: &str,
    cmd: &Obj<'p>,
    placeholders: Vec<String>,
    timeout: u32,
) -> PyResult<Obj<'p>> {
    let py = cmd.py();
    let parser = cloud_parser(
        py,
        &format!("strix cloud {group} {verb_label}"),
        Some(&text(&cmd.getattr("help")?)?),
    )?;
    let display = py.import("strix.interface")?.getattr("display")?;
    for name in placeholders {
        let dest = display.call_method1("_dest", (&name,))?;
        let opts = kw!(py,"metavar"=>display.call_method1("_metavar",(name,))?);
        parser.call_method("add_argument", (dest,), Some(&opts))?;
    }
    for field in ["query", "body"] {
        for param in cmd.getattr(field)?.try_iter()? {
            parameter(&parser, &param?, field == "query")?;
        }
    }
    let binary = cmd.getattr("binary")?.is_truthy()?;
    let path = text(&cmd.getattr("path")?)?;
    let method = text(&cmd.getattr("method")?)?;
    let audit = path == "/audit";
    let json_help = if binary {
        "With --output, print structured download metadata as JSON."
    } else if audit {
        "Print JSON results, or download metadata when exporting with --output."
    } else {
        "Print the raw JSON response."
    };
    switch(&parser, "--json", json_help)?;
    option(&parser, "--token", "", "API token override.", None)?;
    option(
        &parser,
        "--workspace-id",
        "ORG_ID",
        "Expected workspace for an override CLI token (or STRIX_WORKSPACE_ID).",
        None,
    )?;
    option(&parser, "--app-url", "URL", "Platform URL override.", None)?;
    option(
        &parser,
        "--timeout",
        "SECONDS",
        "Request timeout in seconds.",
        None,
    )?;
    if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        option(
            &parser,
            "--data",
            "JSON",
            "JSON object with extra request fields. Use @file to read a file, or - for stdin.",
            None,
        )?;
    }
    if cmd.getattr("idempotent")?.is_truthy()? {
        option(
            &parser,
            "--idempotency-key",
            "KEY",
            concat!(
                "Stable key for an exact retry after an ambiguous response. A fresh UUID is ",
                "generated when omitted; never reuse a key for a different request."
            ),
            None,
        )?;
    }
    if path == "/billing/auto-topup" && method == "PUT" {
        switch(
            &parser,
            "--no-monthly-cap",
            "Remove the monthly cap. Omit this flag to keep the stored cap.",
        )?;
    }
    if binary || audit {
        let output = if audit && !binary {
            "Write the CSV or NDJSON-compatible export to this file."
        } else {
            "Write to this file."
        };
        option(&parser, "--output", "FILE", output, None)?;
        switch(&parser, "--force", "Replace --output if it already exists.")?;
    }
    if cmd.getattr("link")?.is_truthy()? {
        switch(
            &parser,
            "--no-browser",
            "Do not open the browser. Print the URL only.",
        )?;
    }
    if cmd.getattr("wait_path")?.is_truthy()? || cmd.getattr("wait_self")?.is_truthy()? {
        switch(
            &parser,
            "--wait",
            "Wait until the operation reaches a final state.",
        )?;
        option(
            &parser,
            "--wait-timeout",
            "SECONDS",
            &format!("Maximum total time to wait before returning an error (default: {timeout})."),
            Some(timeout.into()),
        )?;
    }
    if path == "/billing/topup" {
        let mode = parser.call_method0("add_mutually_exclusive_group")?;
        switch(
            &mode,
            "--yes",
            "Explicitly authorize payment without a TTY prompt. Required in non-interactive mode.",
        )?;
        switch(
            &mode,
            "--no-pay",
            "Print the payment challenge instead of paying it.",
        )?;
        option(
            &parser,
            "--payment-method",
            "PM_ID",
            concat!(
                "Pay with the mppx wallet client and this Stripe payment method ",
                "instead of the Stripe Link wallet. Defaults to MPPX_STRIPE_PAYMENT_METHOD."
            ),
            None,
        )?;
    }
    if path == "/scans" && method == "POST" {
        source_review_options(&parser)?;
    }
    Ok(parser)
}

// Consent by digest and immediate interactive approval are mutually exclusive.
fn source_review_options(parser: &Obj<'_>) -> PyResult<()> {
    let py = parser.py();
    option(
        parser,
        "--source",
        "DIRECTORY",
        "Package a local directory, upload it, and attach it to this scan.",
        None,
    )?;
    switch(
        parser,
        "--dry-run",
        "Build and print the source manifest without uploading or starting a scan.",
    )?;
    let consent = parser.call_method0("add_mutually_exclusive_group")?;
    switch(
        &consent,
        "--yes",
        "Approve the source snapshot built by this invocation without a prompt.",
    )?;
    option(
        &consent,
        "--approve-sha256",
        "SHA256",
        concat!(
            "Upload only if the archive exactly matches this --dry-run SHA-256 digest. ",
            "Best for agent and CI approval handoffs."
        ),
        None,
    )?;
    switch(
        parser,
        "--show-files",
        "Include every selected relative path in the source manifest.",
    )?;
    let exclude = kw!(py,"action"=>"append","default"=>PyList::empty(py),"metavar"=>"GLOB",
        "help"=>"Exclude a path glob from the upload. May be repeated.");
    parser.call_method("add_argument", ("--exclude",), Some(&exclude))?;
    switch(
        parser,
        "--include-hidden",
        "Include hidden files except .git and secret-like filenames.",
    )?;
    switch(
        parser,
        "--include-sensitive",
        "Include files with secret-like names. Use only after reviewing --dry-run.",
    )?;
    switch(
        parser,
        "--include-archives",
        "Include nested archives. Use only when they are required source inputs.",
    )
}

// The positional arguments and their escaping must agree, including when
// values contain slashes, braces, spaces or non-ASCII characters.
fn placeholders(path: &str) -> Vec<String> {
    path.split('{')
        .skip(1)
        .filter_map(|part| part.split_once('}'))
        .filter(|(name, _)| !name.is_empty())
        .map(|(name, _)| name.to_owned())
        .collect()
}

#[pyfunction]
pub(super) fn build_parser<'p>(group: &str, verb_label: &str, cmd: &Obj<'p>) -> PyResult<Obj<'p>> {
    let timeout = cmd
        .py()
        .import("strix.interface.cloud.runner")?
        .getattr("_DEFAULT_WAIT_TIMEOUT_S")?
        .extract()?;
    common_parser(
        group,
        verb_label,
        cmd,
        placeholders(&text(&cmd.getattr("path")?)?),
        timeout,
    )
}

#[pyfunction]
pub(super) fn format_path(cmd: &Obj<'_>, args: &Obj<'_>) -> PyResult<String> {
    let py = cmd.py();
    let mut path = text(&cmd.getattr("path")?)?;
    let display = py.import("strix.interface.display")?;
    for field in placeholders(&path) {
        let dest = display
            .call_method1("_dest", (&field,))?
            .extract::<String>()?;
        let value = args.getattr(dest.as_str())?.str()?;
        let escaped = py
            .import("urllib.parse")?
            .call_method1("quote", (value, ""))?
            .extract::<String>()?;
        path = path.replace(&format!("{{{field}}}"), &escaped);
    }
    Ok(path)
}

/// Apply explicit options first. Check required fields only after merging
/// the JSON input, and distinguish an omitted cap from an explicit null.
#[pyfunction]
pub(super) fn validated_fields<'p>(cmd: &Obj<'p>, args: &Obj<'p>) -> PyResult<(Map<'p>, Map<'p>)> {
    let query = collect(args, &cmd.getattr("query")?)?;
    let body = collect(args, &cmd.getattr("body")?)?;
    let data = attr(args, "data")?;
    if data.is_truthy()? {
        let policy = args.py().import("strix.interface.cloud_policy")?;
        let extra = policy.call_method1("_load_data", (data,))?;
        policy.call_method1("_merge_extra_body", (&body, extra))?;
    }
    validate_body(cmd, &body)?;
    if attr(args, "no_monthly_cap")?.is_truthy()? {
        body.set_item("monthly_cap_credits", args.py().None())?;
    }
    Ok((query, body))
}

#[test]
fn only_complete_nonempty_fields_are_positional() {
    assert_eq!(placeholders("/a/{one}/{two}/{}//{open"), ["one", "two"]);
    assert_eq!(placeholders("/{{inner}}/{inner}"), ["inner", "inner"]);
    assert!(placeholders("/plain").is_empty());
}
