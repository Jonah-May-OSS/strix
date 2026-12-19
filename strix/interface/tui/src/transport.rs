//! Local terminal transport helpers.
mod launch;
use super::*;
use pyo3::exceptions::{PyConnectionError, PyPermissionError, PyTimeoutError};

fn sidecar(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.tui.sidecar")
}

#[pyfunction]
fn tui_executable() -> &'static str {
    if cfg!(windows) {
        "strix-tui.exe"
    } else {
        "strix-tui"
    }
}

#[pyfunction]
fn tui_source_dir(py: Python<'_>) -> PyResult<Obj<'_>> {
    let file = py.import("strix.interface.tui")?.getattr("__file__")?;
    py.import("pathlib")?
        .call_method1("Path", (file,))?
        .call_method0("resolve")?
        .getattr("parent")
}
#[pyfunction]
fn project_root(py: Python<'_>) -> PyResult<Obj<'_>> {
    tui_source_dir(py)?.getattr("parents")?.get_item(2)
}
#[pyfunction]
fn child_environment(py: Python<'_>) -> PyResult<Obj<'_>> {
    py.import("strix.utils.local_policy")?
        .call_method1("process_environment", ("terminal",))
}

#[pyfunction]
fn _recv_exactly<'p>(connection: &Obj<'p>, size: usize) -> PyResult<Bound<'p, PyBytes>> {
    let mut bytes = Vec::new();
    while bytes.len() < size {
        let data = connection.call_method1("recv", (size - bytes.len(),))?;
        let chunk = data.cast::<PyBytes>()?.as_bytes();
        if chunk.is_empty() {
            return Err(PyConnectionError::new_err(
                "TUI IPC peer closed during authentication",
            ));
        }
        bytes.extend_from_slice(chunk);
    }
    Ok(PyBytes::new(connection.py(), &bytes))
}

#[pyfunction]
fn _authenticate_connection(
    connection: &Obj<'_>,
    address: &Obj<'_>,
    expected_token: &str,
) -> PyResult<()> {
    let py = connection.py();
    if !matches!(
        address.get_item(0)?.extract::<String>()?.as_str(),
        "127.0.0.1" | "::1"
    ) {
        return Err(PyConnectionError::new_err(
            "TUI IPC connection did not originate from loopback",
        ));
    }
    connection.call_method1(
        "settimeout",
        (sidecar(py)?.getattr("_WINDOWS_AUTH_TIMEOUT")?,),
    )?;
    let supplied = _recv_exactly(connection, expected_token.chars().count())?
        .call_method1("decode", ("ascii",))?;
    if !py
        .import("hmac")?
        .call_method1("compare_digest", (supplied, expected_token))?
        .is_truthy()?
    {
        return Err(PyPermissionError::new_err("TUI IPC authentication failed"));
    }
    connection.call_method1("settimeout", (py.None(),))?;
    Ok(())
}

#[pyfunction(signature=(listener,expected_token,process=None,connect_timeout=None))]
fn _accept_authenticated_connection<'p>(
    listener: &Obj<'p>,
    expected_token: &str,
    process: Option<&Obj<'p>>,
    connect_timeout: Option<f64>,
) -> PyResult<Obj<'p>> {
    let py = listener.py();
    let m = sidecar(py)?;
    let timeout = match connect_timeout {
        Some(t) => t,
        None => m.getattr("_WINDOWS_AUTH_TIMEOUT")?.extract()?,
    };
    let poll = m
        .getattr("_WINDOWS_ACCEPT_POLL_INTERVAL")?
        .extract::<f64>()?;
    let now = py.import("time")?.getattr("monotonic")?;
    let deadline = now.call0()?.extract::<f64>()? + timeout;
    listener.call_method1("settimeout", (timeout.min(poll),))?;
    // A loopback listener doesn't see EOF when the child exits before connecting.
    let pair = loop {
        match listener.call_method0("accept") {
            Ok(pair) => break pair,
            Err(e) if e.is_instance_of::<PyTimeoutError>(py) => {
                if let Some(child) = process {
                    if !child.call_method0("poll")?.is_none() {
                        return Err(PyConnectionError::new_err(format!(
                            "TUI exited with status {} before connecting",
                            child.getattr("returncode")?
                        )));
                    }
                }
                if now.call0()?.extract::<f64>()? >= deadline {
                    return Err(PyTimeoutError::new_err(
                        "Timed out waiting for the TUI to connect",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    };
    let socket = pair.get_item(0)?;
    if let Err(e) = _authenticate_connection(&socket, &pair.get_item(1)?, expected_token) {
        socket.call_method0("close")?;
        return Err(e);
    }
    Ok(socket)
}

#[pyfunction]
fn _prepare_listener<'p>(listener: &Obj<'p>, env: &Map<'p>) -> PyResult<Obj<'p>> {
    let py = listener.py();
    let socket = py.import("socket")?;
    listener.call_method1(
        "setsockopt",
        (
            socket.getattr("SOL_SOCKET")?,
            socket.getattr("SO_REUSEADDR")?,
            1,
        ),
    )?;
    listener.call_method1("bind", (("127.0.0.1", 0),))?;
    listener.call_method1("listen", (1,))?;
    let token = py.import("secrets")?.call_method1("token_hex", (32,))?;
    let name = listener.call_method0("getsockname")?;
    env.set_item(
        "STRIX_TUI_ADDR",
        format!("{}:{}", name.get_item(0)?, name.get_item(1)?),
    )?;
    env.set_item("STRIX_TUI_TOKEN", &token)?;
    Ok(token)
}

#[pyfunction]
fn check_return_code(py: Python<'_>, return_code: i64) -> PyResult<()> {
    if return_code != 0 {
        return Err(PyErr::from_value(
            sidecar(py)?.call_method1("TuiProcessExitedError", (return_code,))?,
        ));
    }
    Ok(())
}

pub fn register(m: &Module<'_>) -> PyResult<()> {
    launch::register(m)?;
    m.add("_WINDOWS_AUTH_TIMEOUT", 10.0)?;
    m.add("_WINDOWS_ACCEPT_POLL_INTERVAL", 0.2)?;
    m.add(
        "package_version",
        m.py()
            .import("strix.interface.display")?
            .getattr("package_version")?,
    )?;
    export!(
        m,
        tui_executable,
        tui_source_dir,
        project_root,
        child_environment,
        _recv_exactly,
        _authenticate_connection,
        _accept_authenticated_connection,
        _prepare_listener,
        check_return_code
    )
}

#[test]
fn fragmented_or_closed_peer() -> PyResult<()> {
    Python::attach(|py| {
        let socket = py.import("types")?.call_method0("SimpleNamespace")?;
        let chunks = PyList::new(
            py,
            [
                PyBytes::new(py, b"ab"),
                PyBytes::new(py, b"c"),
                PyBytes::new(py, b""),
            ],
        )?;
        let read = py.import("unittest.mock")?.call_method(
            "Mock",
            (),
            Some(&kw!(py,"side_effect"=>chunks)),
        )?;
        socket.setattr("recv", read)?;
        assert_eq!(_recv_exactly(&socket, 3)?.as_bytes(), b"abc");
        assert!(_recv_exactly(&socket, 1)
            .unwrap_err()
            .is_instance_of::<PyConnectionError>(py));
        Ok(())
    })
}
#[test]
fn reject_remote_before_reading() -> PyResult<()> {
    Python::attach(|py| {
        let peer = PyList::new(py, ["192.0.2.1"])?;
        assert!(_authenticate_connection(py.None().bind(py), &peer, "x")
            .unwrap_err()
            .is_instance_of::<PyConnectionError>(py));
        Ok(())
    })
}
