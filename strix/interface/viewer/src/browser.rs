//! HTTP server lifetime and session credentials for the local report viewer.
use super::*;

fn server(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    py.import("strix.interface.viewer.server")
}

// Keep credentials out of repr() and allow GC to traverse the callback dictionary.
#[pyclass(dict, module = "strix.interface.viewer", name = "_ViewerSession")]
struct ViewerSession;

// Only the launching operator gets the bootstrap token. The reader never sees it.
#[pyfunction(name="_ViewerState",signature=(run_dir,steer_handler=None,approval_state=None,approval_decide=None))]
fn viewer_state<'p>(
    run_dir: &Obj<'p>,
    steer_handler: Option<&Obj<'p>>,
    approval_state: Option<&Obj<'p>>,
    approval_decide: Option<&Obj<'p>>,
) -> PyResult<Obj<'p>> {
    let py = run_dir.py();
    let state = Bound::new(py, ViewerSession)?.into_any();
    state.setattr("run_dir", run_dir)?;
    state.setattr("base_dir", run_dir.getattr("parent")?)?;
    state.setattr(
        "reader",
        py.import("strix.interface.viewer")?
            .call_method0("ReportReader")?,
    )?;
    state.setattr("steer_handler", steer_handler)?;
    state.setattr("approval_state", approval_state)?;
    state.setattr("approval_decide", approval_decide)?;
    state.setattr(
        "session_token",
        py.import("secrets")?.call_method1("token_urlsafe", (32,))?,
    )?;
    state.setattr(
        "policy",
        py.import("strix.utils.local_policy")?
            .call_method1("local_policy", ("viewer_policy",))?,
    )?;
    state.setattr("cookie_name", "")?;
    Ok(state)
}

#[pyfunction]
fn bundle_is_built(py: Python<'_>) -> PyResult<bool> {
    Ok(!py
        .import("strix.interface.viewer.native")?
        .call_method1("executable", ("strix-report", "STRIX_REPORT_BIN"))?
        .is_none())
}

#[pyfunction]
fn authorized_url(py: Python<'_>, base_url: &str, token: &str) -> PyResult<String> {
    let query = PyDict::new(py);
    query.set_item("token", token)?;
    let encoded = py
        .import("urllib.parse")?
        .call_method1("urlencode", (query,))?;
    Ok(format!("{base_url}/?{encoded}"))
}

#[pyfunction]
fn _open_browser(py: Python<'_>, url: &str) -> PyResult<()> {
    match py.import("webbrowser")?.call_method1("open", (url,)) {
        Err(e) if e.is_instance_of::<PyException>(py) => {
            server(py)?
                .getattr("logger")?
                .call_method1("debug", ("could not open the viewer browser",))?;
        }
        Err(e) => return Err(e),
        Ok(_) => (),
    }
    Ok(())
}

#[pyfunction]
fn _serve_until_shutdown(httpd: &Obj<'_>, reader: &Obj<'_>) -> PyResult<()> {
    let result = httpd.call_method0("serve_forever");
    reader.call_method0("close")?;
    result.map(|_| ())
}

fn bind<'p>(handler: &Obj<'p>, host: &str, port: i64) -> PyResult<Obj<'p>> {
    let py = handler.py();
    let constructor = py.import("http.server")?.getattr("ThreadingHTTPServer")?;
    match constructor.call1(((host, port), handler)) {
        Err(e) if port != 0 && e.is_instance_of::<PyOSError>(py) => {
            server(py)?.getattr("logger")?.call_method1(
                "info",
                (
                    "viewer port %s unavailable, falling back to an ephemeral port",
                    port,
                ),
            )?;
            constructor.call1(((host, 0), handler))
        }
        other => other,
    }
}

fn start(httpd: &Obj<'_>, state: &Obj<'_>) -> PyResult<u16> {
    let py = httpd.py();
    httpd.setattr("daemon_threads", true)?;
    let bound_port = httpd
        .getattr("server_address")?
        .get_item(1)?
        .extract::<u16>()?;
    let prefix = state.getattr("policy")?.get_item("cookie_prefix")?;
    state.setattr("cookie_name", format!("{prefix}{bound_port}"))?;
    let options = PyDict::new(py);
    options.set_item("name", "strix-viewer")?;
    options.set_item("daemon", true)?;
    options.set_item("target", wrap_pyfunction!(_serve_until_shutdown, py)?)?;
    options.set_item("args", (httpd, state.getattr("reader")?))?;
    py.import("threading")?
        .call_method("Thread", (), Some(&options))?
        .call_method0("start")?;
    Ok(bound_port)
}

#[pyfunction(signature=(run_dir,*,host="127.0.0.1",port=0,open_browser=true,steer_handler=None,approval_state=None,approval_decide=None))]
fn serve<'p>(
    run_dir: &Obj<'p>,
    host: &str,
    port: i64,
    open_browser: bool,
    steer_handler: Option<&Obj<'p>>,
    approval_state: Option<&Obj<'p>>,
    approval_decide: Option<&Obj<'p>>,
) -> PyResult<(Obj<'p>, String, String)> {
    let py = run_dir.py();
    let module = server(py)?;
    let state = module.call_method1(
        "_ViewerState",
        (run_dir, steer_handler, approval_state, approval_decide),
    )?;
    let token = state.getattr("session_token")?.extract::<String>()?;
    let handler = module.call_method1("_make_handler", (&state,))?;
    let httpd = bind(&handler, host, port)?;
    let bound_port = match start(&httpd, &state) {
        Ok(port) => port,
        Err(err) => {
            httpd.call_method0("server_close")?;
            state.getattr("reader")?.call_method0("close")?;
            return Err(err);
        }
    };
    let url = format!("http://{host}:{bound_port}");
    if open_browser {
        module.call_method1("_open_browser", (authorized_url(py, &url, &token)?,))?;
    }
    Ok((httpd, url, token))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(viewer_state, m)?)?;
    m.add_function(wrap_pyfunction!(authorized_url, m)?)?;
    m.add_function(wrap_pyfunction!(_open_browser, m)?)?;
    m.add_function(wrap_pyfunction!(bundle_is_built, m)?)?;
    m.add_function(wrap_pyfunction!(serve, m)?)
}

#[test]
fn operator_link_encodes_reserved_characters() -> PyResult<()> {
    Python::attach(|py| {
        assert_eq!(
            authorized_url(py, "http://localhost:8080", "abc+ /?&=")?,
            "http://localhost:8080/?token=abc%2B+%2F%3F%26%3D"
        );
        Ok(())
    })
}

#[test]
fn failed_server_loop_closes_reader() -> PyResult<()> {
    Python::attach(|py| {
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let httpd = mock.call0()?;
        let reader = mock.call0()?;
        httpd
            .getattr("serve_forever")?
            .setattr("side_effect", py.get_type::<PyOSError>())?;
        assert!(_serve_until_shutdown(&httpd, &reader)
            .unwrap_err()
            .is_instance_of::<PyOSError>(py));
        reader
            .getattr("close")?
            .call_method0("assert_called_once")?;
        Ok(())
    })
}
