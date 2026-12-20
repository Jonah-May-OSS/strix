//! Subscription account storage, token response handling and SDK client.
//! Keep SDK imports lazy, and refresh on a worker thread before each request.
use pyo3::{
    exceptions::PyException,
    prelude::*,
    types::{PyDict, PyList, PySlice, PyString},
};
#[path = "../../../await_sdk.rs"]
mod await_sdk;
mod responses;

type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;

fn profile<'p>(m: &Module<'p>, operation: &str, record: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    let options = PyDict::new(m.py());
    if let Some(record) = record {
        options.set_item("record", record)?;
    }
    m.call_method(
        "profile",
        (m.getattr("AUTH_PATH")?, operation),
        Some(&options),
    )
}

#[pyfunction(pass_module)]
fn read_record<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    profile(m, "read", None)
}

#[pyfunction(pass_module)]
fn is_authenticated(m: &Module<'_>) -> PyResult<bool> {
    Ok(!m.call_method0("read_record")?.is_none())
}

#[pyfunction(pass_module)]
fn save_record<'p>(m: &Module<'p>, record: &Obj<'p>) -> PyResult<()> {
    profile(m, "save", Some(record))?;
    Ok(())
}

#[pyfunction(pass_module)]
fn logout(m: &Module<'_>) -> PyResult<()> {
    profile(m, "remove", None)?;
    Ok(())
}

#[pyfunction(signature=(error,code,message=None))]
fn auth_init(error: &Obj<'_>, code: &str, message: Option<&str>) -> PyResult<()> {
    error.setattr("code", code)?;
    error.py().get_type::<PyException>().call_method1(
        "__init__",
        (error, message.filter(|v| !v.is_empty()).unwrap_or(code)),
    )?;
    Ok(())
}

#[pyfunction(signature=(error,model,original=None))]
fn guard_init(error: &Obj<'_>, model: &str, original: Option<&Obj<'_>>) -> PyResult<()> {
    error.setattr("model", model)?;
    error.setattr("original", original)?;
    let message=format!("'{model}' was blocked by ChatGPT's content guardrails (flagged as a possible cybersecurity risk). Set STRIX_LLM to a model that isn't blocked and re-run.");
    error
        .py()
        .get_type::<PyException>()
        .call_method1("__init__", (error, message))?;
    Ok(())
}

fn exception(m: &Module<'_>, name: &str, init: &Obj<'_>) -> PyResult<()> {
    let py = m.py();
    let attrs = PyDict::new(py);
    attrs.set_item("__module__", "strix.config.codex")?;
    attrs.set_item(
        "__init__",
        py.import("functools")?
            .call_method1("partialmethod", (init,))?,
    )?;
    m.add(
        name,
        py.import("builtins")?
            .call_method1("type", (name, (py.get_type::<PyException>(),), attrs))?,
    )
}

#[pyfunction(pass_module)]
fn is_content_guardrail_error(m: &Module<'_>, exc: &Obj<'_>) -> PyResult<bool> {
    if exc.is_instance(&m.getattr("CodexContentGuardrailError")?)? {
        return Ok(true);
    }
    let text = exc.str()?.call_method0("lower")?;
    Ok(text.contains("flagged for possible cybersecurity risk")?
        || text.contains("trusted access for cyber")?)
}

fn auth_error(m: &Module<'_>, code: &str, message: &str) -> PyResult<PyErr> {
    Ok(PyErr::from_value(
        m.call_method1("CodexAuthError", (code, message))?,
    ))
}

fn response_data<'p>(m: &Module<'p>, response: &Obj<'p>) -> PyResult<Obj<'p>> {
    let status = response.getattr("status_code")?.extract::<i32>()?;
    let content = response.getattr("content")?;
    if status >= 400 {
        let detail = response
            .getattr("text")?
            .get_item(PySlice::new(m.py(), 0, 300, 1))?;
        return Err(auth_error(
            m,
            "token_http_error",
            &format!("HTTP {status}: {detail}"),
        )?);
    }
    if !content.is_truthy()? {
        return Ok(PyDict::new(m.py()).into_any());
    }
    let data = m.py().import("json")?.call_method1("loads", (content,))?;
    if !data.is_instance_of::<PyDict>() {
        return Err(auth_error(
            m,
            "bad_response",
            "token endpoint returned non-object",
        )?);
    }
    Ok(data)
}

#[pyfunction(pass_module)]
fn _post_form<'p>(m: &Module<'p>, payload: &Obj<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let requests = py.import("requests")?;
    let headers = PyDict::new(py);
    headers.set_item("Accept", "application/json")?;
    let options = PyDict::new(py);
    options.set_item("headers", headers)?;
    options.set_item("data", payload)?;
    options.set_item("timeout", m.getattr("_TOKEN_TIMEOUT")?)?;
    let send = || {
        let manager = requests.call_method("post", (m.getattr("TOKEN_URL")?,), Some(&options))?;
        let response = manager.call_method0("__enter__")?;
        let result = response_data(m, &response);
        manager.call_method1("__exit__", (py.None(), py.None(), py.None()))?;
        result
    };
    match send() {
        Err(err) if err.is_instance(py, &requests.getattr("RequestException")?) => {
            let mapped = auth_error(m, "unavailable", &err.value(py).str()?.to_string())?;
            mapped.set_cause(py, Some(err));
            Err(mapped)
        }
        result => result,
    }
}

#[pyfunction]
async fn stamp_request(request: Py<PyAny>) -> PyResult<()> {
    let operation = Python::attach(|py| -> PyResult<_> {
        let token = py
            .import("strix.config.codex")?
            .getattr("get_valid_token")?;
        Ok(py
            .import("asyncio")?
            .call_method1("to_thread", (token,))?
            .unbind())
    })?;
    let credentials = await_sdk::wait(operation).await?;
    Python::attach(|py| {
        let (access, account) = credentials.extract::<(String, String)>(py)?;
        let headers = request.bind(py).getattr("headers")?;
        headers.set_item("Authorization", format!("Bearer {access}"))?;
        headers.set_item("chatgpt-account-id", account)
    })
}

#[pyfunction(pass_module)]
fn build_openai_client<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let py = m.py();
    let http = py.import("httpx")?;
    let sdk = py.import("openai")?;
    let log = py.import("strix.llm.request_log")?;
    m.call_method0("get_valid_token")?;
    let timeouts = PyDict::new(py);
    timeouts.set_item("connect", 30.)?;
    let transport = PyDict::new(py);
    transport.set_item(
        "timeout",
        http.call_method("Timeout", (600.,), Some(&timeouts))?,
    )?;
    let hooks = PyDict::new(py);
    hooks.set_item(
        "request",
        PyList::new(py, [wrap_pyfunction!(stamp_request, m)?])?,
    )?;
    transport.set_item("event_hooks", hooks)?;
    let client = http.call_method("AsyncClient", (), Some(&transport))?;
    log.call_method1("observe_http_client", (&client,))?;
    let headers = PyDict::new(py);
    headers.set_item("OpenAI-Beta", "responses=experimental")?;
    headers.set_item("originator", m.getattr("ORIGINATOR")?)?;
    let options = PyDict::new(py);
    options.set_item("api_key", "strix-codex-oauth")?;
    options.set_item("base_url", m.getattr("CODEX_BASE_URL")?)?;
    options.set_item("http_client", client)?;
    options.set_item("default_headers", headers)?;
    sdk.call_method("AsyncOpenAI", (), Some(&options))
}

#[pyfunction(pass_module)]
fn get_subscription_client<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    let client = m.getattr("_subscription_client")?;
    if !client.is_none() {
        return Ok(client);
    }
    let client = m.call_method0("build_openai_client")?;
    m.setattr("_subscription_client", &client)?;
    Ok(client)
}

#[pymodule(gil_used = true)]
fn codex(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let config = py.import("strix.config")?;
    let subscription = config.getattr("subscription")?;
    m.setattr(
        "__doc__",
        r#"ChatGPT (Codex) subscription auth: OAuth login, token refresh, and the OpenAI
client that routes inference through the ChatGPT backend.

Mirrors OpenAI's Codex CLI: OAuth 2.0 + PKCE against ``auth.openai.com``, with the
access token sent as a ``Bearer`` token to ``chatgpt.com/backend-api/codex``. Using
a ChatGPT subscription outside OpenAI's own products is not officially supported by
OpenAI; the user chooses this path knowingly. The OAuth constants are OpenAI's own
Codex CLI values (the backend only accepts that client)."#,
    )?;
    m.add("PROVIDER", "codex")?;
    m.add("CLIENT_ID", "app_EMoamEEZ73f0CkXaXp7hrann")?;
    m.add("AUTHORIZE_URL", "https://auth.openai.com/oauth/authorize")?;
    m.add("TOKEN_URL", "https://auth.openai.com/oauth/token")?;
    m.add("CALLBACK_HOST", "localhost")?;
    m.add("CALLBACK_PORT", 1455)?;
    m.add("CALLBACK_PATH", "/auth/callback")?;
    m.add("SCOPE", "openid profile email offline_access")?;
    m.add("CODEX_BASE_URL", "https://chatgpt.com/backend-api/codex")?;
    m.add("ORIGINATOR", "codex_cli_rs")?;
    m.add("_TOKEN_TIMEOUT", 30)?;
    let uri = PyString::new(py, "http://{}:{}{}").call_method1(
        "format",
        (
            m.getattr("CALLBACK_HOST")?,
            m.getattr("CALLBACK_PORT")?,
            m.getattr("CALLBACK_PATH")?,
        ),
    )?;
    m.add("REDIRECT_URI", uri)?;
    m.add(
        "_refresh_lock",
        py.import("threading")?.call_method0("Lock")?,
    )?;
    let home = py
        .import("pathlib")?
        .getattr("Path")?
        .call_method0("home")?;
    m.add(
        "AUTH_PATH",
        home.call_method1("joinpath", (".strix", "subscription-auth.json"))?,
    )?;
    m.add(
        "profile",
        py.import("strix.utils.local_policy")?.getattr("profile")?,
    )?;
    m.add("_subscription_client", py.None())?;
    exception(
        m,
        "CodexAuthError",
        &wrap_pyfunction!(auth_init, m)?.into_any(),
    )?;
    exception(
        m,
        "CodexContentGuardrailError",
        &wrap_pyfunction!(guard_init, m)?.into_any(),
    )?;
    for key in [
        "parse_redirect_input",
        "SUBSCRIPTION_PREFIX",
        "subscription_model",
        "auth_mode",
    ] {
        m.add(key, config.getattr(key)?)?;
    }
    for key in [
        "generate_pkce",
        "create_state",
        "build_authorize_url",
        "exchange_code",
        "refresh_tokens",
        "get_valid_token",
    ] {
        m.add(key, subscription.getattr(key)?)?;
    }
    for key in [
        "record_from_token_response",
        "account_id_from_jwt",
        "near_expiry",
    ] {
        m.add(format!("_{key}").as_str(), subscription.getattr(key)?)?;
    }
    m.add_function(wrap_pyfunction!(read_record, m)?)?;
    m.add_function(wrap_pyfunction!(is_authenticated, m)?)?;
    m.add_function(wrap_pyfunction!(save_record, m)?)?;
    m.add_function(wrap_pyfunction!(logout, m)?)?;
    m.add_function(wrap_pyfunction!(is_content_guardrail_error, m)?)?;
    m.add_function(wrap_pyfunction!(_post_form, m)?)?;
    m.add_function(wrap_pyfunction!(build_openai_client, m)?)?;
    responses::register(m)?;
    m.add_function(wrap_pyfunction!(get_subscription_client, m)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_shapes_and_unicode_error_limit() -> PyResult<()> {
        Python::attach(|py| {
            let m = PyModule::new(py, "codex_test")?;
            exception(
                &m,
                "CodexAuthError",
                &wrap_pyfunction!(auth_init, &m)?.into_any(),
            )?;
            let response = py.import("types")?.call_method0("SimpleNamespace")?;
            response.setattr("status_code", 200)?;
            response.setattr("content", "")?;
            assert_eq!(response_data(&m, &response)?.len()?, 0);
            response.setattr("content", r#"{"expires_in":42}"#)?;
            assert_eq!(
                response_data(&m, &response)?
                    .get_item("expires_in")?
                    .extract::<i32>()?,
                42
            );
            response.setattr("content", "[]")?;
            let error = response_data(&m, &response).unwrap_err();
            assert_eq!(
                error.value(py).getattr("code")?.extract::<String>()?,
                "bad_response"
            );
            response.setattr("status_code", 403)?;
            response.setattr("text", "\u{2603}".repeat(301))?;
            let error = response_data(&m, &response).unwrap_err();
            assert_eq!(
                error.value(py).getattr("code")?.extract::<String>()?,
                "token_http_error"
            );
            assert_eq!(
                error.value(py).str()?.to_string(),
                format!("HTTP 403: {}", "\u{2603}".repeat(300))
            );
            Ok(())
        })
    }
}
