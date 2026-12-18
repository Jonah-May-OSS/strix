use super::*;

// Ignore malformed error documents, but never swallow cancellation.
fn error_field(response: &Obj<'_>, key: &str) -> PyResult<String> {
    let py = response.py();
    match response.call_method0("json") {
        Ok(data) if data.is_instance_of::<PyDict>() => field(&data, key),
        Ok(_) => Ok(String::new()),
        Err(e)
            if e.is_instance_of::<PyValueError>(py)
                || e.is_instance_of::<pyo3::exceptions::PyAttributeError>(py) =>
        {
            Ok(String::new())
        }
        Err(e) => Err(e),
    }
}

pub(super) fn detail(response: &Obj<'_>) -> PyResult<String> {
    let msg = error_field(response, "detail")?;
    if !msg.is_empty() {
        return Ok(msg);
    }
    Ok(format!("HTTP {}", response.getattr("status_code")?))
}

pub(super) fn object<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let result = match response.call_method0("json") {
        Err(e) if e.is_instance_of::<PyValueError>(response.py()) => {
            return Err(PlatformAuthError::new_err(
                "the server returned a response that is not JSON",
            ))
        }
        other => other?,
    };
    if !result.is_instance_of::<PyDict>() {
        return Err(PlatformAuthError::new_err(
            "the server returned an unexpected response shape",
        ));
    }
    Ok(result)
}

fn success(response: &Obj<'_>) -> PyResult<bool> {
    Ok((200..300).contains(&response.getattr("status_code")?.extract::<i32>()?))
}

pub(super) fn post<'p>(
    py: Python<'p>,
    url: &str,
    suffix: &str,
    body: Option<&Map<'p>>,
) -> PyResult<Obj<'p>> {
    let requests = py.import("requests")?;
    let opts = kw!(py,"timeout"=>30,"allow_redirects"=>false);
    if let Some(data) = body {
        opts.set_item("json", data)?;
    }
    let response = match requests.call_method(
        "post",
        (format!("{url}/api/v1/cli/login{suffix}"),),
        Some(&opts),
    ) {
        Err(e) if e.is_instance(py, &requests.getattr("RequestException")?) => {
            return Err(PlatformAuthError::new_err(format!(
                "could not reach {url}: {}",
                e.value(py)
            )))
        }
        other => other?,
    };
    if !success(&response)? {
        return Err(PlatformAuthError::new_err(detail(&response)?));
    }
    Ok(response)
}

fn positive(value: Obj<'_>, default: i32, max: i32) -> PyResult<i32> {
    let py = value.py();
    let n = match py.import("builtins")?.call_method1("int", (value,)) {
        Err(e)
            if e.is_instance_of::<PyValueError>(py)
                || e.is_instance_of::<pyo3::exceptions::PyTypeError>(py)
                || e.is_instance_of::<pyo3::exceptions::PyOverflowError>(py) =>
        {
            return Ok(default)
        }
        other => other?,
    };
    if n.le(0)? {
        Ok(default)
    } else if n.gt(max)? {
        Ok(max)
    } else {
        n.extract()
    }
}

fn bind<'p>(record: &Obj<'p>, url: &str) -> PyResult<Obj<'p>> {
    let py = record.py();
    let secret = get(record, "api_token")?;
    if !secret.is_instance_of::<PyString>() || !secret.call_method0("strip")?.is_truthy()? {
        return Err(PlatformAuthError::new_err(
            "the server returned a sign-in response without an API token",
        ));
    }
    let urls = py.import("urllib.parse")?;
    let parsed = urls.call_method1("urlsplit", (url,))?;
    let scheme = parsed.getattr("scheme")?.extract::<String>()?;
    let netloc = parsed.getattr("netloc")?.extract::<String>()?;
    if !matches!(scheme.as_str(), "http" | "https")
        || netloc.is_empty()
        || !parsed.getattr("username")?.is_none()
        || !parsed.getattr("password")?.is_none()
        || parsed.getattr("query")?.is_truthy()?
        || parsed.getattr("fragment")?.is_truthy()?
        || url.contains('\\')
        || url.chars().any(char::is_whitespace)
        || netloc.contains('%')
    {
        return Err(PlatformAuthError::new_err(
            "the configured platform URL is invalid",
        ));
    }
    let out = record.cast::<PyDict>()?.copy()?;
    let path = parsed.getattr("path")?.call_method1("rstrip", ("/",))?;
    out.set_item(
        "app_url",
        urls.call_method1(
            "urlunsplit",
            ((scheme, netloc.to_lowercase(), path, "", ""),),
        )?,
    )?;
    let prefs = record.call_method1("get", ("requested_scopes", get(record, "scopes")?))?;
    if let Ok(items) = prefs.cast::<PyList>() {
        if items.iter().all(|v| v.is_instance_of::<PyString>()) {
            let keys = py.get_type::<PyDict>().call_method1("fromkeys", (items,))?;
            out.set_item(
                "requested_scopes",
                keys.call_method0("keys")?
                    .try_iter()?
                    .collect::<PyResult<Vec<_>>>()?,
            )?;
        }
    }
    Ok(out.into_any())
}

fn show(console: &Obj<'_>, code: &str, url: &str) -> PyResult<()> {
    let py = console.py();
    let value = clean(&PyString::new(py, code))?;
    let label = py.import("rich.text")?.getattr("Text")?.call_method1(
        "assemble",
        (("Confirmation code: ", "dim"), (value, "bold cyan")),
    )?;
    let panel = py.import("rich.panel")?.getattr("Panel")?.call_method(
        "fit",
        (label,),
        Some(&kw!(py,"title"=>"Verify this device")),
    )?;
    console.call_method1("print", (panel,))?;
    say(
        console,
        "Open this URL in your browser and confirm the code:",
    )?;
    console.call_method(
        "print",
        (clean(&PyString::new(py, url))?,),
        Some(&kw!(py,"markup"=>false,"soft_wrap"=>true)),
    )?;
    Ok(())
}

#[pyfunction(pass_module,signature=(console,*,open_browser,scopes=None,scope_profile=None,workspace=None,device_name=None))]
pub(super) fn _run_device_flow<'p>(
    m: &Module<'p>,
    console: &Obj<'p>,
    open_browser: bool,
    scopes: Option<Vec<String>>,
    scope_profile: Option<String>,
    workspace: Option<&str>,
    device_name: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let app = m.call_method0("_app_url")?.extract::<String>()?;
    let interactive =
        workspace.is_some() || (tty(py, "stdin")? && scopes.is_none() && scope_profile.is_none());
    let identity = match read_or_create_identity(m, device_name) {
        Err(e) if e.is_instance_of::<PyOSError>(py) || e.is_instance_of::<PyValueError>(py) => {
            return Err(PlatformAuthError::new_err(format!(
                "could not prepare the CLI device identity: {}",
                e.value(py)
            )))
        }
        other => other?,
    };
    let auth = object(&post(py, &app, "", None)?)?;
    let mut uri = field(&auth, "verification_uri_complete")?;
    if uri.is_empty() {
        uri = field(&auth, "verification_uri")?;
    }
    let device = field(&auth, "device_code")?;
    if device.is_empty() || uri.is_empty() {
        return Err(PlatformAuthError::new_err(
            "the server returned an incomplete device authorization",
        ));
    }
    if !py
        .import("strix.interface.url_safety")?
        .call_method(
            "is_safe_web_url",
            (&uri,),
            Some(&kw!(py,"trusted_origin"=>&app)),
        )?
        .is_truthy()?
    {
        return Err(PlatformAuthError::new_err(
            "the server returned an invalid verification URL",
        ));
    }
    let expires = positive(get(&auth, "expires_in")?, 300, 1800)?;
    let mut interval = positive(get(&auth, "interval")?, 5, 60)?;
    show(console, &field(&auth, "user_code")?, &uri)?;
    if open_browser {
        browser(py, &uri)?;
    }
    say(console, "[dim]Waiting for browser confirmation…[/]")?;
    let body = kw!(py,"device_code"=>device);
    body.update(identity.as_mapping())?;
    if interactive {
        body.set_item("interactive", true)?;
    } else if let Some(s) = scopes.as_ref().filter(|s| !s.is_empty()) {
        body.set_item("scopes", s)?;
    } else if let Some(p) = scope_profile.as_ref().filter(|s| !s.is_empty()) {
        body.set_item("scope_profile", p)?;
    }
    let requests = py.import("requests")?;
    let time = py.import("time")?;
    let now = || time.call_method0("monotonic")?.extract::<f64>();
    let deadline = now()? + f64::from(expires);
    let poll_url = format!("{app}/api/v1/cli/login/poll");
    let opts = kw!(py,"json"=>body,"timeout"=>30,"allow_redirects"=>false);
    loop {
        let remaining = deadline - now()?;
        if remaining <= 0.0 {
            break;
        }
        time.call_method1("sleep", (f64::from(interval).min(remaining),))?;
        let response = match requests.call_method("post", (&poll_url,), Some(&opts)) {
            Err(e) if e.is_instance(py, &requests.getattr("RequestException")?) => continue,
            other => other?,
        };
        if success(&response)? {
            let mut record = object(&response)?;
            if get(&record, "selection_required")?.is_truthy()? {
                record =
                    selection::complete(console, &app, &record, scopes, scope_profile, workspace)?;
            }
            return bind(&record, &app);
        }
        let kind = error_field(&response, "error")?;
        match kind.as_str() {
            "authorization_pending" => (),
            "slow_down" => interval = (interval + 5).min(60),
            "expired_token" => break,
            "access_denied" => {
                return Err(PlatformAuthError::new_err(
                    "the sign-in request was denied in the browser",
                ))
            }
            _ => return Err(PlatformAuthError::new_err(detail(&response)?)),
        }
    }
    Err(PlatformAuthError::new_err(
        "the sign-in request expired. Run `strix cloud login` again.",
    ))
}

#[test]
fn rejects_ambiguous_issuers() -> PyResult<()> {
    Python::attach(|py| {
        let data = kw!(py,"api_token"=>"test","scopes"=>vec!["a","a"]);
        for url in [
            "http://user@host",
            "https://example.com?x",
            "https://example.com/#x",
            "https://exam%70le.com",
        ] {
            assert!(bind(&data, url).is_err())
        }
        let out = bind(&data, "https://HOST/base/")?;
        assert!(out.get_item("app_url")?.eq("https://host/base")?);
        assert_eq!(out.get_item("requested_scopes")?.len()?, 1);
        Ok(())
    })
}
