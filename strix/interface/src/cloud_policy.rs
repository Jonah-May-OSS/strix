//! Local policy for the managed CLI. No network calls. URL parsing uses
//! the same SplitResult and IP classifications as the Python HTTP adapter.
use crate::api::{
    attr, cloud_error, env, field, get, http, Module, Obj, PyDict, PyString, PyValueError,
};
use crate::file_identity::{_check_file_identity, _selection_stat};
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;

type Origin = (String, String, u16);

fn failure(module: &Module<'_>, message: &str, exit: &str) -> PyResult<PyErr> {
    let options = kw!(module.py(),"exit_code"=>module.getattr(exit)?);
    Ok(PyErr::from_value(module.call_method(
        "CloudError",
        (message,),
        Some(&options),
    )?))
}

fn caused(py: Python<'_>, error: PyErr, cause: PyErr) -> PyErr {
    error.set_cause(py, Some(cause));
    error
}

fn parse<'p>(value: &Obj<'p>, label: &str, allow_query: bool) -> PyResult<Obj<'p>> {
    let py = value.py();
    let invalid = || cloud_error(py, &format!("{label} is invalid"));
    let split = py
        .import("urllib.parse")?
        .call_method1("urlsplit", (value,))
        .and_then(|parsed| {
            let port = parsed.getattr("port")?.extract::<Option<u16>>()?;
            Ok((parsed, port))
        });
    let (parsed, port) = match split {
        Err(e) if e.is_instance_of::<PyTypeError>(py) || e.is_instance_of::<PyValueError>(py) => {
            return Err(caused(py, invalid()?, e))
        }
        other => other?,
    };
    let host = parsed.getattr("hostname")?;
    let scheme = parsed.getattr("scheme")?;
    if !(scheme.eq("https")? || scheme.eq("http")?)
        || !host.is_truthy()?
        || !parsed.getattr("username")?.is_none()
        || !parsed.getattr("password")?.is_none()
        || (!allow_query && parsed.getattr("query")?.is_truthy()?)
        || parsed.getattr("fragment")?.is_truthy()?
        || parsed.getattr("netloc")?.contains("%")?
        || value.contains("\\")?
        || value
            .extract::<String>()?
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
    {
        return Err(invalid()?);
    }
    if let Err(e) = host.call_method1("encode", ("ascii",)) {
        if !e.is_instance_of::<pyo3::exceptions::PyUnicodeEncodeError>(py) {
            return Err(e);
        }
        return Err(caused(
            py,
            cloud_error(py, &format!("{label} contains a non-ASCII hostname"))?,
            e,
        ));
    }
    if port == Some(0) {
        return Err(invalid()?);
    }
    Ok(parsed)
}

#[pyfunction(signature=(value,*,label,allow_query=false))]
fn _parse_origin_url<'p>(value: &Obj<'p>, label: &str, allow_query: bool) -> PyResult<Obj<'p>> {
    parse(value, label, allow_query)
}

#[pyfunction]
fn _origin(parsed: &Obj<'_>) -> PyResult<Origin> {
    let scheme = parsed.getattr("scheme")?.extract::<String>()?;
    let hostname = parsed
        .getattr("hostname")?
        .extract::<Option<String>>()?
        .unwrap_or_default()
        .to_lowercase();
    let port = parsed
        .getattr("port")?
        .extract::<Option<u16>>()?
        .filter(|p| *p != 0)
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Ok((scheme, hostname, port))
}

#[pyfunction]
fn _is_loopback_host(py: Python<'_>, hostname: &str) -> PyResult<bool> {
    let lower = hostname.to_lowercase();
    let name = lower.trim_end_matches('.');
    if name == "localhost" || name.ends_with(".localhost") {
        return Ok(true);
    }
    match py.import("ipaddress")?.call_method1("ip_address", (name,)) {
        Ok(ip) => ip.getattr("is_loopback")?.extract(),
        Err(e) if e.is_instance_of::<PyValueError>(py) => Ok(false),
        Err(e) => Err(e),
    }
}

fn managed_storage(host: &str) -> bool {
    host.strip_suffix(".supabase.co").is_some_and(|id| {
        !id.is_empty()
            && id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

#[pyfunction]
fn _validate_upload_url(signed_url: &Obj<'_>) -> PyResult<()> {
    let py = signed_url.py();
    // Only a signed storage URL may include an opaque query.
    let target = parse(signed_url, "source upload URL", true)?;
    if !target
        .getattr("path")?
        .call_method1("startswith", ("/storage/v1/",))?
        .is_truthy()?
    {
        return Err(cloud_error(
            py,
            "source upload refused a URL outside the storage API",
        )?);
    }
    let app = parse(
        &http(py)?.call_method0("app_url")?,
        "configured platform URL",
        false,
    )?;
    let endpoint = _origin(&target)?;
    let configured = _origin(&app)?;
    if endpoint == configured
        || (_is_loopback_host(py, &configured.1)? && _is_loopback_host(py, &endpoint.1)?)
        || (endpoint.0 == "https" && endpoint.2 == 443 && managed_storage(&endpoint.1))
    {
        return Ok(());
    }
    Err(cloud_error(py,"source upload refused an untrusted storage origin; only the configured platform origin and managed Supabase storage are allowed")?)
}

#[pyfunction]
fn _validate_stored_token_origin(record: &Obj<'_>) -> PyResult<()> {
    let py = record.py();
    let module = http(py)?;
    let stored = get(record, "app_url")?;
    if !stored.is_instance_of::<PyString>() || !stored.is_truthy()? {
        return Err(failure(&module,"the stored sign-in is not bound to a trusted platform. Run `strix cloud login` again before using it.","EXIT_AUTH")?);
    }
    let matches = || -> PyResult<bool> {
        let issuer = _origin(&parse(&stored, "stored platform URL", false)?)?;
        let active = _origin(&parse(
            &module.call_method0("app_url")?,
            "configured platform URL",
            false,
        )?)?;
        Ok(issuer == active)
    };
    match matches(){
        Err(e) if e.is_instance(py,&module.getattr("CloudError")?)=>{
            let reason=failure(&module,"the stored sign-in has an invalid platform binding. Run `strix cloud login` again.","EXIT_AUTH")?;
            Err(caused(py,reason,e))
        }
        Ok(false)=>Err(failure(&module,"the stored sign-in belongs to a different platform. Refusing to send its token; run `strix cloud login` for the configured platform or supply an explicit token.","EXIT_AUTH")?),
        Ok(true)=>Ok(()),
        Err(e)=>Err(e)
    }
}

fn stored_field<'p>(module: &Module<'p>, key: &str) -> PyResult<Option<Obj<'p>>> {
    let record = module.call_method0("read_record")?;
    if record.is_none() {
        return Ok(None);
    }
    let value = get(&record, key)?;
    Ok((value.is_instance_of::<PyString>() && value.is_truthy()?).then_some(value))
}

#[pyfunction(signature=(*,base_url=None,timeout=None,token_override=false,workspace_id=None))]
fn configure(
    py: Python<'_>,
    base_url: Option<&str>,
    timeout: Option<f64>,
    token_override: bool,
    workspace_id: Option<&str>,
) -> PyResult<()> {
    let module = http(py)?;
    module.setattr(
        "_app_url_override",
        base_url
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/')),
    )?;
    module.setattr("_token_override_active", token_override)?;
    let explicit = match workspace_id.filter(|s| !s.is_empty()) {
        Some(id) => Some(id.to_owned()),
        None => env(py, "STRIX_WORKSPACE_ID")?
            .extract::<Option<String>>()?
            .filter(|s| !s.is_empty()),
    };
    let workspace = if let Some(id) = explicit {
        Some(PyString::new(py, &id).call_method0("strip")?)
    } else if !token_override && !env(py, "STRIX_API_TOKEN")?.is_truthy()? {
        match stored_field(&module, "organization_id")? {
            Some(id) => {
                let trimmed = id.call_method0("strip")?;
                trimmed.is_truthy()?.then_some(trimmed)
            }
            None => None,
        }
    } else {
        None
    };
    module.setattr("_workspace_id_override", workspace)?;
    if let Some(seconds) = timeout {
        if !seconds.is_finite() || seconds <= 0.0 {
            return Err(failure(
                &module,
                "request timeout must be a finite number greater than 0.",
                "EXIT_USAGE",
            )?);
        }
        module.setattr("_timeout_s", seconds)?;
    }
    Ok(())
}

#[pyfunction]
fn app_url(py: Python<'_>) -> PyResult<Obj<'_>> {
    let module = http(py)?;
    let override_url = module.getattr("_app_url_override")?;
    if override_url.is_truthy()? {
        return Ok(override_url);
    }
    let viewer = module.call_method0("load_settings")?.getattr("viewer")?;
    let configured = viewer.getattr("app_url")?.call_method1("rstrip", ("/",))?;
    let fields = attr(&viewer, "model_fields_set")?;
    if env(py, "STRIX_APP_URL")?.is_truthy()?
        || (!fields.is_none() && fields.contains("app_url")?)
        || module.getattr("_token_override_active")?.is_truthy()?
        || env(py, "STRIX_API_TOKEN")?.is_truthy()?
    {
        return Ok(configured);
    }
    if let Some(stored) = stored_field(&module, "app_url")? {
        match parse(&stored, "stored platform URL", false) {
            Ok(_) => return stored.call_method1("rstrip", ("/",)),
            Err(e) if e.is_instance(py, &module.getattr("CloudError")?) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(configured)
}

#[pyfunction(signature=(r#override=None),text_signature="(override=None)")]
fn api_token<'p>(py: Python<'p>, r#override: Option<Obj<'p>>) -> PyResult<Obj<'p>> {
    let module = http(py)?;
    let mut token = match r#override {
        Some(value) if value.is_truthy()? => value,
        _ => env(py, "STRIX_API_TOKEN")?,
    };
    if !token.is_truthy()? {
        let record = module.call_method0("read_record")?;
        if !record.is_none() {
            let stored = get(&record, "api_token")?;
            if stored.is_instance_of::<PyString>() {
                module.call_method1("_validate_stored_token_origin", (&record,))?;
                token = stored;
            }
        }
    }
    if token.is_truthy()? {
        let value = token.call_method0("strip")?;
        if value.is_truthy()? {
            return Ok(value);
        }
    }
    Err(failure(
        &module,
        "not signed in. Run `strix cloud login`, or set STRIX_API_TOKEN.",
        "EXIT_AUTH",
    )?)
}

#[pyfunction]
fn parsed<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    if response
        .getattr("headers")?
        .call_method1("get", ("content-type", ""))?
        .contains("application/json")?
    {
        match response.call_method0("json") {
            Err(e) if e.is_instance_of::<PyValueError>(response.py()) => {}
            other => return other,
        }
    }
    response.getattr("text")
}

#[pyfunction]
fn check<'p>(response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = response.py();
    let module = http(py)?;
    let data = module.call_method1("parsed", (response,))?;
    let status = response.getattr("status_code")?.extract::<i32>()?;
    if (200..300).contains(&status) {
        let content = response
            .getattr("headers")?
            .call_method1("get", ("content-type", ""))?;
        if !content
            .call_method0("lower")?
            .contains("application/json")?
        {
            return Err(cloud_error(py,"the server returned a non-JSON response. Check STRIX_APP_URL and preview access, then retry.")?);
        }
        return match response.call_method0("json") {
            Err(e) if e.is_instance_of::<PyValueError>(py) => {
                let error=cloud_error(py,"the server returned malformed JSON. Check STRIX_APP_URL and preview access, then retry.")?;
                Err(caused(py, error, e))
            }
            other => other,
        };
    }
    let mut detail = String::new();
    let mut code = String::new();
    if data.is_instance_of::<PyDict>() {
        detail = field(&data, "detail")?;
        if detail.is_empty() {
            detail = field(&data, "error")?;
        }
        code = field(&data, "code")?;
        if code.is_empty() {
            code = field(&data, "error_code")?;
        }
        let nested = get(&data, "error")?;
        if nested.is_instance_of::<PyDict>() {
            if code.is_empty() {
                code = field(&nested, "code")?;
            }
            let message = field(&nested, "message")?;
            if !message.is_empty() {
                detail = message;
            }
        }
    }
    if code == "scan_credit_limit_reached" || status == 402 {
        return Err(PyErr::from_value(module.call_method(
            "payment_required_error",
            (data,),
            Some(&kw!(py,"detail"=>detail)),
        )?));
    }
    if detail.is_empty() {
        detail = format!("HTTP {status}");
    }
    let exit = if matches!(status, 401 | 403) {
        "EXIT_AUTH"
    } else {
        "EXIT_ERROR"
    };
    let options = kw!(py,"exit_code"=>module.getattr(exit)?,"payload"=>data);
    Err(PyErr::from_value(module.call_method(
        "CloudError",
        (detail,),
        Some(&options),
    )?))
}

#[pyfunction]
fn _check_upload(response: &Obj<'_>) -> PyResult<()> {
    let py = response.py();
    let status = response.getattr("status_code")?.extract::<i32>()?;
    if (300..400).contains(&status) {
        return Err(cloud_error(
            py,
            "source upload refused an unexpected redirect",
        )?);
    }
    if response.getattr("ok")?.is_truthy()? {
        return Ok(());
    }
    let mut detail = String::new();
    match response.call_method0("json") {
        Ok(payload) if payload.is_instance_of::<PyDict>() => {
            detail = field(&payload, "message")?;
            if detail.is_empty() {
                detail = field(&payload, "error")?;
            }
        }
        Err(e) if !e.is_instance_of::<PyValueError>(py) => return Err(e),
        _ => {}
    }
    if detail.is_empty() {
        detail = format!("source upload failed (HTTP {status})");
    }
    Err(cloud_error(py, &detail)?)
}

pub(super) fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let module = PyModule::new(py, "strix.interface.cloud_policy")?;
    functions(&module)?;
    crate::source_privacy::register(&module)?;
    crate::cloud_errors::register(&module)?;
    crate::cloud_status::register(&module)?;
    crate::consent::register(&module)?;
    crate::cloud_output::register(&module)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item(module.name()?, &module)?;
    parent.add("cloud_policy", module)
}
fn valid_key(key: &str) -> bool {
    (1..=200).contains(&key.len())
        && key.as_bytes()[0].is_ascii_alphanumeric()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/=-".contains(&b))
}

#[pyfunction]
fn _resolve_idempotency_key(cmd: &Obj<'_>, args: &Obj<'_>) -> PyResult<Option<String>> {
    if !cmd.getattr("idempotent")?.is_truthy()? {
        return Ok(None);
    }
    let py = cmd.py();
    let supplied = attr(args, "idempotency_key")?;
    let key = if supplied.is_instance_of::<PyString>() {
        supplied.extract::<String>().unwrap_or_default()
    } else {
        py.import("strix.interface.cloud.runner")?
            .call_method0("uuid4")?
            .str()?
            .extract()?
    };
    if !valid_key(&key) {
        return Err(failure(
            &http(py)?,
            concat!(
                "--idempotency-key must be 1-200 characters, start with a letter or digit, and ",
                "contain only letters, digits, '.', '_', ':', '/', '=', or '-'."
            ),
            "EXIT_USAGE",
        )?);
    }
    Ok(Some(key))
}

fn explicitly_true(fields: &Obj<'_>, name: &str) -> PyResult<bool> {
    Ok(get(fields, name)?.is(pyo3::types::PyBool::new(fields.py(), true)))
}

#[pyfunction]
fn _idempotency_response_is_retryable(response: &Obj<'_>) -> PyResult<bool> {
    match response.getattr("status_code")?.extract::<i32>()? {
        429 | 500..=599 => Ok(true),
        409 => {
            let fields = http(response.py())?.call_method1("parsed", (response,))?;
            if !fields.is_instance_of::<PyDict>() {
                return Ok(false);
            }
            let code = get(&fields, "code")?;
            Ok(explicitly_true(&fields, "retry_safe")?
                || code.eq("idempotency_request_in_progress")?
                || code.eq("idempotency_outcome_unknown")?)
        }
        _ => Ok(false),
    }
}

#[pyfunction]
pub(super) fn _scan_rejection_is_definitive(response: &Obj<'_>) -> PyResult<bool> {
    let fields = http(response.py())?.call_method1("parsed", (response,))?;
    if fields.is_instance_of::<PyDict>() {
        // An explicit retry hint takes precedence over a conflicting terminal
        // flag. Keep the archive until the outcome is unambiguous.
        if explicitly_true(&fields, "retry_safe")? {
            return Ok(false);
        }
        if explicitly_true(&fields, "terminal")? {
            return Ok(true);
        }
    }
    Ok(matches!(
        response.getattr("status_code")?.extract::<i32>()?,
        400..=404 | 409 | 413 | 415 | 422
    ))
}

#[test]
fn terminal_and_retry_flags_must_be_json_booleans() -> PyResult<()> {
    Python::attach(|py| {
        let fields = PyDict::new(py);
        fields.set_item("terminal", 1)?;
        fields.set_item("retry_safe", "true")?;
        assert!(!explicitly_true(&fields, "terminal")?);
        assert!(!explicitly_true(&fields, "retry_safe")?);
        fields.set_item("retry_safe", true)?;
        assert!(explicitly_true(&fields, "retry_safe")?);
        Ok(())
    })
}

#[test]
fn opaque_keys_have_bounded_ascii_syntax() {
    for key in ["", "_private", "bad key", "abc\n", "α", &"X".repeat(201)] {
        assert!(!valid_key(key));
    }
    assert!(valid_key("0._:/=-") && valid_key(&"z".repeat(200)));
}

fn functions(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        configure,
        app_url,
        api_token,
        _parse_origin_url,
        _origin,
        _is_loopback_host,
        _validate_stored_token_origin,
        _validate_upload_url,
        _check_upload,
        _resolve_idempotency_key,
        _idempotency_response_is_retryable,
        _scan_rejection_is_definitive,
        _selection_stat,
        _check_file_identity,
        parsed,
        check
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_storage_requires_a_single_project_label() {
        assert!(managed_storage("app-42.supabase.co"));
        for host in [
            ".supabase.co",
            "supabase.co",
            "two.labels.supabase.co",
            "app.supabase.co.example",
            "app.supabase.co.",
            "app_test.supabase.co",
        ] {
            assert!(!managed_storage(host));
        }
    }

    #[test]
    fn origins_normalize_case_and_default_ports_but_keep_custom_ports() -> PyResult<()> {
        Python::attach(|py| {
            let origin = |s: &str| _origin(&parse(&PyString::new(py, s), "test", false)?);
            assert_eq!(
                origin("HTTPS://Example.org/path")?,
                origin("https://example.org:443")?
            );
            assert_eq!(origin("http://[::1]")?, origin("http://[::1]:80")?);
            assert_ne!(
                origin("https://example.org")?,
                origin("https://example.org:444")?
            );
            assert_ne!(
                origin("https://example.org")?,
                origin("http://example.org")?
            );
            Ok(())
        })
    }

    #[test]
    fn non_loopback_names_do_not_qualify_for_local_storage() -> PyResult<()> {
        Python::attach(|py| {
            for name in ["localhost", "x.localhost.", "::1", "127.0.0.2"] {
                assert!(_is_loopback_host(py, name)?);
            }
            for name in ["localhost.example", "notlocalhost", "192.0.2.1", "::"] {
                assert!(!_is_loopback_host(py, name)?);
            }
            Ok(())
        })
    }
}
