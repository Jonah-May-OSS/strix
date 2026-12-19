//! Local subscription profile data and OAuth state. The Python SDK adapter
//! owns transport, HTTP error handling and the async client.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict, PyFloat, PyInt, PyList, PyString},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    path::Path,
};

type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;
type Dict<'p> = Bound<'p, PyDict>;
const ACCOUNT_CLAIM: &str = "https://api.openai.com/auth";
const SKEW: f64 = 300.0;

fn adapter(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.config.codex")
}

fn auth_error(m: &Module<'_>, code: &str, message: &str) -> PyErr {
    match m.call_method1("CodexAuthError", (code, message)) {
        Ok(exc) => PyErr::from_value(exc),
        Err(e) => e,
    }
}

fn unpadded(data: &Obj<'_>) -> PyResult<String> {
    let encoded = data
        .py()
        .import("base64")?
        .call_method1("urlsafe_b64encode", (data,))?;
    Ok(encoded
        .call_method1("decode", ("ascii",))?
        .extract::<String>()?
        .trim_end_matches('=')
        .into())
}

#[pyfunction]
fn generate_pkce(py: Python<'_>) -> PyResult<(String, String)> {
    let verifier = unpadded(&py.import("secrets")?.call_method1("token_bytes", (64,))?)?;
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = unpadded(&PyBytes::new(py, &digest))?;
    Ok((verifier, challenge))
}

#[pyfunction]
fn create_state(py: Python<'_>) -> PyResult<String> {
    py.import("secrets")?
        .call_method1("token_hex", (16,))?
        .extract()
}

#[pyfunction]
fn build_authorize_url(py: Python<'_>, challenge: &str, state: &str) -> PyResult<String> {
    let m = adapter(py)?;
    let args = PyDict::new(py);
    args.set_item("response_type", "code")?;
    args.set_item("client_id", m.getattr("CLIENT_ID")?)?;
    args.set_item("redirect_uri", m.getattr("REDIRECT_URI")?)?;
    args.set_item("scope", m.getattr("SCOPE")?)?;
    args.set_item("code_challenge", challenge)?;
    args.set_item("code_challenge_method", "S256")?;
    args.set_item("state", state)?;
    args.set_item("id_token_add_organizations", "true")?;
    args.set_item("codex_cli_simplified_flow", "true")?;
    args.set_item("originator", m.getattr("ORIGINATOR")?)?;
    let query = py
        .import("urllib.parse")?
        .call_method1("urlencode", (args,))?;
    Ok(format!("{}?{query}", m.getattr("AUTHORIZE_URL")?))
}

fn string_field<'p>(obj: &Obj<'p>, key: &str) -> PyResult<Option<Obj<'p>>> {
    let Ok(map) = obj.cast::<PyDict>() else {
        return Ok(None);
    };
    match map.get_item(key)? {
        Some(v) if v.is_instance_of::<PyString>() && v.is_truthy()? => Ok(Some(v)),
        _ => Ok(None),
    }
}

/// This is routing metadata only. A decoded claim never establishes identity
/// or authorizes access. The provider validates the token on use.
#[pyfunction]
fn account_id_from_jwt<'p>(py: Python<'p>, token: Option<&str>) -> PyResult<Option<Obj<'p>>> {
    let Some(token) = token else { return Ok(None) };
    let mut parts = token.split('.');
    let (Some(_), Some(body), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    let padded = format!("{body}{}", "=".repeat((4 - body.len() % 4) % 4));
    let payload = match py
        .import("base64")?
        .call_method1("urlsafe_b64decode", (padded,))
        .and_then(|bytes| py.import("json")?.call_method1("loads", (bytes,)))
    {
        Ok(v) => v,
        Err(e) if e.is_instance_of::<PyValueError>(py) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Ok(data) = payload.cast::<PyDict>() else {
        return Ok(None);
    };
    if let Some(claim) = data.get_item(ACCOUNT_CLAIM)? {
        if let Some(id) = string_field(&claim, "chatgpt_account_id")? {
            return Ok(Some(id));
        }
    }
    if let Some(orgs) = data.get_item("organizations")? {
        if let Ok(items) = orgs.cast::<PyList>() {
            if !items.is_empty() {
                return string_field(&items.get_item(0)?, "id");
            }
        }
    }
    Ok(None)
}

fn number(value: &Obj<'_>) -> PyResult<Option<f64>> {
    if value.is_instance_of::<PyFloat>() || value.is_instance_of::<PyInt>() {
        Ok(Some(value.extract()?))
    } else {
        Ok(None)
    }
}

fn now(py: Python<'_>) -> PyResult<f64> {
    py.import("time")?.call_method0("time")?.extract()
}

#[pyfunction(signature=(data,refresh_fallback=None))]
fn record_from_token_response<'p>(
    data: &Dict<'p>,
    refresh_fallback: Option<&Obj<'p>>,
) -> PyResult<Dict<'p>> {
    let py = data.py();
    let m = adapter(py)?;
    let access = string_field(data, "access_token")?
        .ok_or_else(|| auth_error(&m, "bad_response", "token response missing access_token"))?;
    let mut refresh = data.call_method1("get", ("refresh_token",))?;
    if !refresh.is_truthy()? {
        if let Some(previous) = refresh_fallback {
            refresh = previous.clone();
        }
    }
    if !refresh.is_instance_of::<PyString>() || !refresh.is_truthy()? {
        return Err(auth_error(
            &m,
            "bad_response",
            "token response missing refresh_token",
        ));
    }
    let mut account = account_id_from_jwt(py, Some(&access.extract::<String>()?))?;
    if account.is_none() {
        if let Some(id) = string_field(data, "id_token")? {
            account = account_id_from_jwt(py, Some(&id.extract::<String>()?))?;
        }
    }
    let account = account.ok_or_else(|| {
        auth_error(
            &m,
            "no_account_id",
            "could not read chatgpt_account_id from token",
        )
    })?;
    let ttl = number(&data.call_method1("get", ("expires_in",))?)?.unwrap_or(3600.0);
    let result = PyDict::new(py);
    result.set_item("type", "oauth")?;
    result.set_item("provider", m.getattr("PROVIDER")?)?;
    result.set_item("access", access)?;
    result.set_item("refresh", refresh)?;
    result.set_item("account_id", account)?;
    result.set_item("expires_at", now(py)? + ttl)?;
    Ok(result)
}

#[pyfunction]
fn exchange_code<'p>(code: &Obj<'p>, verifier: &Obj<'p>) -> PyResult<Dict<'p>> {
    let m = adapter(code.py())?;
    let args = PyDict::new(code.py());
    args.set_item("grant_type", "authorization_code")?;
    args.set_item("client_id", m.getattr("CLIENT_ID")?)?;
    args.set_item("code", code)?;
    args.set_item("code_verifier", verifier)?;
    args.set_item("redirect_uri", m.getattr("REDIRECT_URI")?)?;
    record_from_token_response(m.call_method1("_post_form", (args,))?.cast()?, None)
}

#[pyfunction]
fn refresh_tokens<'p>(refresh_token: &Obj<'p>) -> PyResult<Dict<'p>> {
    let m = adapter(refresh_token.py())?;
    let args = PyDict::new(refresh_token.py());
    args.set_item("grant_type", "refresh_token")?;
    args.set_item("client_id", m.getattr("CLIENT_ID")?)?;
    args.set_item("refresh_token", refresh_token)?;
    record_from_token_response(
        m.call_method1("_post_form", (args,))?.cast()?,
        Some(refresh_token),
    )
}

#[pyfunction]
fn near_expiry(record: &Obj<'_>) -> PyResult<bool> {
    let expiry = number(&record.call_method1("get", ("expires_at",))?)?;
    Ok(match expiry {
        Some(ts) => ts - SKEW <= now(record.py())?,
        None => true,
    })
}

fn current<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let record = m.call_method0("read_record")?;
    if record.is_none() {
        return Err(auth_error(
            m,
            "not_authenticated",
            "not signed in; run: strix auth login",
        ));
    }
    Ok(record)
}

fn lock_profile(path: &Path) -> std::io::Result<File> {
    let lock = path.with_extension("lock");
    if let Some(parent) = lock.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock)?;
    file.lock()?;
    Ok(file)
}

fn refresh_locked<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let path = m.getattr("AUTH_PATH")?.extract::<std::path::PathBuf>()?;
    // Retain the process lock even on a filesystem without advisory locking.
    // Dropping the file releases the OS lock on every exit path.
    let _guard = py.detach(|| lock_profile(&path)).ok();
    let record = current(m)?;
    if !near_expiry(&record)? {
        return Ok(record);
    }
    let previous = record.get_item("refresh")?;
    match m.call_method1("refresh_tokens", (&previous,)) {
        Ok(fresh) => {
            m.call_method1("save_record", (&fresh,))?;
            Ok(fresh)
        }
        Err(e) if e.value(py).is_instance(&m.getattr("CodexAuthError")?)? => {
            // Accept a peer's rotation only when it is both distinct and fresh.
            let latest = m.call_method0("read_record")?;
            if latest.is_truthy()?
                && latest.get_item("refresh")?.ne(previous)?
                && !near_expiry(&latest)?
            {
                return Ok(latest);
            }
            Err(e)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction]
fn get_valid_token(py: Python<'_>) -> PyResult<(Obj<'_>, Obj<'_>)> {
    let m = adapter(py)?;
    let mut record = current(&m)?;
    if near_expiry(&record)? {
        let lock = m.getattr("_refresh_lock")?;
        lock.call_method0("acquire")?;
        let result = refresh_locked(&m);
        lock.call_method0("release")?;
        record = result?;
    }
    Ok((record.get_item("access")?, record.get_item("account_id")?))
}

pub(super) fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let m = PyModule::new(py, "strix.config.subscription")?;
    m.setattr("__package__", "strix.config")?;
    m.add_function(wrap_pyfunction!(generate_pkce, &m)?)?;
    m.add_function(wrap_pyfunction!(create_state, &m)?)?;
    m.add_function(wrap_pyfunction!(build_authorize_url, &m)?)?;
    m.add_function(wrap_pyfunction!(account_id_from_jwt, &m)?)?;
    m.add_function(wrap_pyfunction!(record_from_token_response, &m)?)?;
    m.add_function(wrap_pyfunction!(exchange_code, &m)?)?;
    m.add_function(wrap_pyfunction!(refresh_tokens, &m)?)?;
    m.add_function(wrap_pyfunction!(near_expiry, &m)?)?;
    m.add_function(wrap_pyfunction!(get_valid_token, &m)?)?;
    py.import("sys")?
        .getattr("modules")?
        .set_item("strix.config.subscription", &m)?;
    parent.add("subscription", m)
}

#[test]
fn expiry_missing_or_malformed_requires_refresh() -> PyResult<()> {
    Python::attach(|py| {
        let record = PyDict::new(py);
        assert!(near_expiry(&record)?);
        record.set_item("expires_at", "unknown")?;
        assert!(near_expiry(&record)?);
        record.set_item("expires_at", now(py)? + 60.0)?;
        assert!(near_expiry(&record)?);
        record.set_item("expires_at", now(py)? + 3600.0)?;
        assert!(!near_expiry(&record)?);
        Ok(())
    })
}

#[test]
fn organization_fallback_and_malformed_claims() -> PyResult<()> {
    Python::attach(|py| {
        for token in ["missing", "a.b.c.d", "x.invalid.y", "a.W10.b"] {
            assert!(account_id_from_jwt(py, Some(token))?.is_none());
        }
        let body = unpadded(&PyBytes::new(py, br#"{"organizations":[{"id":"local"}]}"#))?;
        assert!(account_id_from_jwt(py, Some(&format!("a.{body}.b")))?
            .unwrap()
            .eq("local")?);
        Ok(())
    })
}
