//! Managed CLI transport. Keep requests' proxy and TLS behavior and never
//! forward authorization headers across redirects.
use pyo3::{
    exceptions::PyOSError,
    prelude::*,
    types::{PyBool, PyDict},
};

type Module<'p> = Bound<'p, PyModule>;
type Obj<'p> = Bound<'p, PyAny>;

#[pyfunction(signature = (error, message, *, exit_code=1, payload=None, next_step=None))]
fn init_error(
    error: &Obj<'_>,
    message: &Obj<'_>,
    exit_code: i32,
    payload: Option<&Obj<'_>>,
    next_step: Option<&Obj<'_>>,
) -> PyResult<()> {
    error
        .py()
        .import("builtins")?
        .getattr("Exception")?
        .call_method1("__init__", (error, message))?;
    error.setattr("exit_code", exit_code)?;
    error.setattr("payload", payload)?;
    error.setattr("next_step", next_step)
}

fn errors(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let builtins = py.import("builtins")?;
    let mut base = builtins.getattr("Exception")?;
    for (name, doc) in [
        (
            "CloudError",
            "A failed cloud command with an exit code and optional recovery instructions.",
        ),
        (
            "CloudTransportError",
            "A request may have reached the platform, but no response was received.",
        ),
    ] {
        let attrs = PyDict::new(py);
        attrs.set_item("__module__", "strix.interface.cloud.http")?;
        attrs.set_item("__doc__", doc)?;
        if name == "CloudError" {
            attrs.set_item(
                "__init__",
                py.import("functools")?
                    .call_method1("partialmethod", (wrap_pyfunction!(init_error, m)?,))?,
            )?;
        }
        base = builtins.call_method1("type", (name, (base,), attrs))?;
        m.add(name, &base)?;
    }
    Ok(())
}

#[pyfunction(pass_module,signature=(*,token_override))]
fn expected_workspace_id<'p>(m: &Module<'p>, token_override: bool) -> PyResult<Option<Obj<'p>>> {
    // An override token must never inherit a workspace from a saved profile.
    // Only the explicit startup selection applies to either kind of token.
    let _ = token_override;
    let workspace = m.getattr("_workspace_id_override")?;
    Ok(workspace.is_truthy()?.then_some(workspace))
}

fn options<'p>(
    m: &Module<'p>,
    token: &Obj<'p>,
) -> PyResult<(Bound<'p, PyDict>, Bound<'p, PyDict>)> {
    let headers = PyDict::new(m.py());
    headers.set_item("Authorization", format!("Bearer {token}"))?;
    let opts = PyDict::new(m.py());
    opts.set_item("headers", &headers)?;
    opts.set_item("allow_redirects", false)?;
    opts.set_item("timeout", m.getattr("_timeout_s")?)?;
    Ok((headers, opts))
}

fn parameters<'p>(
    py: Python<'p>,
    query: Option<&Bound<'p, PyDict>>,
) -> PyResult<Option<Bound<'p, PyDict>>> {
    let params = PyDict::new(py);
    if let Some(query) = query {
        for (key, value) in query.iter() {
            if value.is_instance_of::<PyBool>() {
                params.set_item(key, if value.is_truthy()? { "true" } else { "false" })?;
            } else if !value.is_none() {
                params.set_item(key, value)?;
            }
        }
    }
    Ok((!params.is_empty()).then_some(params))
}

fn failure(m: &Module<'_>, class: &str, context: &str, cause: PyErr) -> PyResult<PyErr> {
    let message = format!("{context}: {}", cause.value(m.py()));
    let err = PyErr::from_value(m.call_method1(class, (message,))?);
    err.set_cause(m.py(), Some(cause));
    Ok(err)
}

#[pyfunction(pass_module,signature=(method,path,*,token=None,query=None,body=None,stream=false,idempotency_key=None))]
#[allow(clippy::too_many_arguments)]
fn request<'p>(
    m: &Module<'p>,
    method: &str,
    path: &str,
    token: Option<&str>,
    query: Option<&Bound<'p, PyDict>>,
    body: Option<&Obj<'p>>,
    stream: bool,
    idempotency_key: Option<&str>,
) -> PyResult<Obj<'p>> {
    let base = m.call_method0("app_url")?;
    let url = format!("{base}/api/v1{path}");
    let (headers, opts) = options(m, &m.call_method1("api_token", (token,))?)?;
    let workspace_args = PyDict::new(m.py());
    workspace_args.set_item("token_override", token.is_some())?;
    let workspace = m.call_method("expected_workspace_id", (), Some(&workspace_args))?;
    if workspace.is_truthy()? {
        headers.set_item("X-Strix-Workspace", workspace)?;
    }
    if let Some(key) = idempotency_key {
        headers.set_item("Idempotency-Key", key)?;
    }
    opts.set_item("params", parameters(m.py(), query)?)?;
    opts.set_item("json", body)?;
    opts.set_item("stream", stream)?;
    let requests = m.getattr("requests")?;
    match requests.call_method("request", (method, url), Some(&opts)) {
        Err(e) if e.is_instance(m.py(), &requests.getattr("RequestException")?) => Err(failure(
            m,
            "CloudTransportError",
            &format!("could not reach {base}"),
            e,
        )?),
        other => other,
    }
}

#[pyfunction(pass_module)]
fn upload_file(
    m: &Module<'_>,
    signed_url: &str,
    upload_token: &Obj<'_>,
    path: &Obj<'_>,
) -> PyResult<()> {
    m.call_method1("_validate_upload_url", (signed_url,))?;
    let requests = m.getattr("requests")?;
    let send = || {
        let (headers, opts) = options(m, upload_token)?;
        headers.set_item("Content-Type", "application/zip")?;
        let file = path.call_method1("open", ("rb",))?;
        opts.set_item("data", &file)?;
        let response = requests.call_method("put", (signed_url,), Some(&opts));
        file.call_method0("close")?;
        response
    };
    let response = match send() {
        Err(e)
            if e.is_instance_of::<PyOSError>(m.py())
                || e.is_instance(m.py(), &requests.getattr("RequestException")?) =>
        {
            return Err(failure(m, "CloudError", "source upload failed", e)?)
        }
        other => other?,
    };
    let checked = m
        .getattr("cloud_policy")?
        .call_method1("_check_upload", (&response,));
    response.call_method0("close")?;
    checked.map(drop)
}

#[pymodule(gil_used = true)]
fn http(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("requests", py.import("requests")?)?;
    m.add(
        "load_settings",
        py.import("strix.config")?.getattr("load_settings")?,
    )?;
    let interface = py.import("strix.interface")?;
    m.add(
        "read_record",
        py.import("strix.interface.platform_cli")?
            .getattr("read_record")?,
    )?;
    let display = interface.getattr("display")?;
    for name in ["payment_required_error", "topup_next_step", "topup_url"] {
        m.add(name, display.getattr(name)?)?;
    }
    let policy = interface.getattr("cloud_policy")?;
    m.add("cloud_policy", &policy)?;
    for name in [
        "configure",
        "app_url",
        "api_token",
        "_validate_stored_token_origin",
        "_validate_upload_url",
        "_parse_origin_url",
        "_origin",
        "_is_loopback_host",
        "parsed",
        "check",
    ] {
        m.add(name, policy.getattr(name)?)?;
    }
    for (name, value) in [
        ("EXIT_OK", 0),
        ("EXIT_ERROR", 1),
        ("EXIT_USAGE", 2),
        ("EXIT_AUTH", 4),
        ("EXIT_PAYMENT", 5),
        ("_DEFAULT_TIMEOUT_S", 120),
        ("_timeout_s", 120),
    ] {
        m.add(name, value)?;
    }
    m.add("_app_url_override", py.None())?;
    m.add("_workspace_id_override", py.None())?;
    m.add("_token_override_active", false)?;
    m.add(
        "TOPUP_COMMAND",
        "strix cloud billing topup --credits <count>",
    )?;
    m.add("BALANCE_COMMAND", "strix cloud billing credits")?;
    errors(m)?;
    m.add_function(wrap_pyfunction!(request, m)?)?;
    m.add_function(wrap_pyfunction!(upload_file, m)?)?;
    m.add_function(wrap_pyfunction!(expected_workspace_id, m)?)
}

#[test]
fn query_omits_nulls_and_preserves_zero() -> PyResult<()> {
    Python::attach(|py| {
        let query = PyDict::new(py);
        query.set_item("missing", py.None())?;
        assert!(parameters(py, Some(&query))?.is_none());
        query.set_item("zero", 0)?;
        query.set_item("flag", false)?;
        let result = parameters(py, Some(&query))?.unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.get_item("zero")?.unwrap().eq(0)?);
        assert!(result.get_item("flag")?.unwrap().eq("false")?);
        Ok(())
    })
}
