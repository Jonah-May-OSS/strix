#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;

mod options;

fn find<'p>(py: Python<'p>, selector: &str, token: &Obj<'p>) -> PyResult<Obj<'p>> {
    let client = http(py)?;
    let response = client.call_method(
        "request",
        ("GET", "/workspaces"),
        Some(&kw!(py,"token"=>token)),
    )?;
    let listed = client.call_method1("check", (response,))?;
    let items = if listed.is_instance_of::<PyDict>() {
        records(&get(&listed, "workspaces")?)
    } else {
        vec![]
    };
    let count = items.len();
    if count == 0 {
        return Err(cloud_error(py, "no workspaces found for this account.")?);
    }
    let wanted = selector.trim();
    if !wanted.is_empty() && wanted.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(i) = wanted.parse::<usize>() {
            if (1..=count).contains(&i) {
                return Ok(items[i - 1].clone());
            }
        }
        return Err(cloud_error(py,&format!("workspace number must be between 1 and {count}. Run `strix cloud workspaces` to see the numbered list."))?);
    }
    let mut matches = vec![];
    let mut names = vec![];
    let folded = fold(py, wanted)?;
    for (i, item) in items.iter().enumerate() {
        if get(item, "id")?.eq(wanted)? {
            return Ok(item.clone());
        }
        let name = item.call_method1("get", ("name", ""))?;
        if fold(py, &text(&name)?)? == folded {
            matches.push(i);
        }
        names.push(format!("{}: {}", i + 1, get(item, "name")?));
    }
    let quoted = PyString::new(py, wanted).repr()?;
    match matches.as_slice() {
        [i] => Ok(items[*i].clone()),
        [] => Err(cloud_error(
            py,
            &format!(
                "no workspace matches {quoted}. Your workspaces: {}",
                names.join(", ")
            ),
        )?),
        _ => {
            let numbers = matches
                .iter()
                .map(|i| (i + 1).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(cloud_error(
                py,
                &format!("multiple workspaces are named {quoted}. Use its list number: {numbers}"),
            )?)
        }
    }
}

fn unknown(py: Python<'_>, detail: &str) -> PyResult<PyErr> {
    let message=format!("workspace switch outcome is unknown: {}. The bearer secret is unchanged; safely rerun the same workspace use command, or list workspaces to check the current one.",clean(&PyString::new(py,detail))?);
    let payload = kw!(py,"switch_outcome_unknown"=>true,"retry_safe"=>true);
    Ok(PyErr::from_value(http(py)?.call_method(
        "CloudError",
        (message,),
        Some(&kw!(py,"payload"=>payload)),
    )?))
}

fn switch<'p>(py: Python<'p>, id: &Obj<'p>, token: &Obj<'p>, body: &Map<'p>) -> PyResult<Obj<'p>> {
    let h = http(py)?;
    let uncertain = |e: PyErr| -> PyResult<Obj<'p>> {
        if e.is_instance(py, &h.getattr("CloudError")?) {
            return Err(unknown(py, &text(e.value(py))?)?);
        }
        Err(e)
    };
    let opts = kw!(py,"token"=>token,"body"=>(!body.is_empty()).then_some(body));
    let response = h
        .call_method(
            "request",
            ("POST", format!("/workspaces/{id}/token")),
            Some(&opts),
        )
        .or_else(uncertain)?;
    let status = response.getattr("status_code")?.extract::<u16>()?;
    let checked = h.call_method1("check", (response,));
    if matches!(status, 400 | 401 | 403 | 404 | 409 | 422) {
        checked
    } else {
        checked.or_else(uncertain)
    }
}

fn use_workspace(
    m: &Module<'_>,
    c: &Obj<'_>,
    args: &Obj<'_>,
    external: bool,
    json: bool,
) -> PyResult<i32> {
    let py = m.py();
    let token = args.getattr("token")?;
    let workspace = find(py, &args.getattr("workspace")?.extract::<String>()?, &token)?;
    let id = workspace.get_item("id")?;
    // Never associate an override credential with the local profile.
    let record = if external {
        PyDict::new(py)
    } else {
        let saved = m.call_method0("read_record")?;
        if saved.is_none() {
            PyDict::new(py)
        } else {
            saved.cast::<PyDict>()?.copy()?
        }
    };
    let body = PyDict::new(py);
    let scopes = args.getattr("scopes")?;
    let profile = args.getattr("scope_profile")?;
    if scopes.is_truthy()? {
        body.set_item("scopes", scopes)?;
        body.set_item("scope_profile", "custom")?;
    } else if profile.is_truthy()? {
        body.set_item("scope_profile", profile)?;
    }
    if !external {
        match m.call_method0("read_or_create_identity") {
            Ok(identity) => {
                body.call_method1("update", (identity,))?;
            }
            Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
                return Err(cloud_error(
                    py,
                    &format!("could not load the CLI device identity: {}", e.value(py)),
                )?)
            }
            Err(e) => return Err(e),
        }
    }
    let result = switch(py, &id, &token, &body)?;
    if !result.is_instance_of::<PyDict>() {
        return Err(unknown(py, "the platform returned an invalid response")?);
    }
    let secret = get(&result, "api_token")?;
    if !secret.is_instance_of::<PyString>() || !secret.call_method0("strip")?.is_truthy()? {
        return Err(unknown(py, "the platform response omitted the token")?);
    }
    let scopes = get(&result, "scopes")?;
    if !scopes
        .cast::<PyList>()
        .is_ok_and(|l| l.iter().all(|v| v.is_instance_of::<PyString>()))
    {
        return Err(unknown(
            py,
            "the platform response contained invalid scopes",
        )?);
    }
    let expiry = get(&result, "expires_at")?;
    record.set_item("api_token", secret)?;
    record.set_item(
        "organization_id",
        result.call_method1("get", ("organization_id", id))?,
    )?;
    record.set_item(
        "organization_name",
        result.call_method1(
            "get",
            (
                "organization_name",
                workspace.call_method1("get", ("name", ""))?,
            ),
        )?,
    )?;
    record.set_item(
        "expires_at",
        if expiry.is_truthy()? {
            expiry
        } else {
            get(&record, "expires_at")?
        },
    )?;
    record.set_item("scopes", &scopes)?;
    record.set_item(
        "requested_scopes",
        result.call_method1("get", ("requested_scopes", scopes))?,
    )?;
    record.set_item(
        "scope_ceiling",
        result.call_method1("get", ("scope_ceiling", PyList::empty(py)))?,
    )?;
    for (k, default) in [("scope_profile", "custom"), ("credential_source", "api")] {
        record.set_item(k, result.call_method1("get", (k, default))?)?;
    }
    for k in ["device_name", "token_id"] {
        record.set_item(k, get(&result, k)?)?;
    }
    record.set_item("app_url", http(py)?.call_method0("app_url")?)?;
    if get(&result, "email")?.is_truthy()? {
        record.set_item("email", result.get_item("email")?)?;
    }
    let path = m.getattr("AUTH_PATH")?;
    if !external {
        if let Err(e) = m.call_method1("save_record", (&record,)) {
            if !e.is_instance_of::<PyOSError>(py) {
                return Err(e);
            }
            let payload =
                kw!(py,"workspace_switched"=>true,"local_record_updated"=>false,"retry_safe"=>true);
            let msg=format!("the platform switched the token, but the local workspace metadata could not be stored in {path}: {}. The bearer is still valid; fix the file and safely rerun the same workspace use command.",e.value(py));
            return Err(PyErr::from_value(http(py)?.call_method(
                "CloudError",
                (msg,),
                Some(&kw!(py,"payload"=>payload)),
            )?));
        }
    }
    if json {
        let public = kw!(py,"workspace_id"=>get(&record,"organization_id")?,"workspace_name"=>get(&record,"organization_name")?,"stored"=>!external);
        for key in [
            "scopes",
            "requested_scopes",
            "scope_ceiling",
            "scope_profile",
            "expires_at",
            "token_id",
            "credential_source",
            "device_name",
        ] {
            public.set_item(key, get(&record, key)?)?;
        }
        emit(c, &public, true)?;
    } else {
        terminal(py)?.call_method(
            "print_account",
            (c, "workspace", record),
            Some(&kw!(py,"show"=>args.getattr("show_scopes")?,"external"=>external,"path"=>path)),
        )?;
    }
    Ok(0)
}

#[pyfunction(pass_module)]
fn run_workspace_use(m: &Module<'_>, argv: Vec<String>) -> PyResult<i32> {
    let py = m.py();
    let c = console(py)?;
    let parser = cloud_parser(
        py,
        "strix cloud workspaces use",
        Some("Switch the stored API token to another workspace."),
    )?;
    options::run_workspace_use(&parser)?;
    let mut json = json_mode(py, argv.iter().any(|s| s == "--json"))?;
    let result = (|| {
        let args = parser.call_method1("parse_args", (argv,))?;
        json = json_mode(py, args.getattr("json")?.is_truthy()?)?;
        use_workspace(m, &c, &args, configure(&args)?, json)
    })();
    result.or_else(|e| cloud_failure(&c, e, json, false))
}

#[pymodule(gil_used = true)]
fn workspaces(m: &Module<'_>) -> PyResult<()> {
    let auth = m.py().import("strix.interface.platform_cli")?;
    for name in [
        "AUTH_PATH",
        "read_or_create_identity",
        "read_record",
        "save_record",
    ] {
        m.add(name, auth.getattr(name)?)?;
    }
    export!(m, run_workspace_use)
}

#[cfg(test)]
mod tests;
