//! Stable keys for locally mirrored Markdown. Resolve filesystem aliases and
//! Git configuration offline. URL parsing never contacts a remote service.
use super::*;
use inventory::strip;
use pyo3::exceptions::PyOSError;

fn git(py: Python<'_>, repo: &Obj<'_>, args: &[&str]) -> PyResult<Option<String>> {
    let subprocess = py.import("subprocess")?;
    let cmd = PyList::new(py, ["git", "-C"])?;
    cmd.append(repo.str()?)?;
    for arg in args {
        cmd.append(arg)?;
    }
    let opts = PyDict::new(py);
    opts.set_item("capture_output", true)?;
    opts.set_item("text", true)?;
    opts.set_item("check", false)?;
    opts.set_item("timeout", 10)?;
    let result = match subprocess.call_method("run", (cmd,), Some(&opts)) {
        Ok(result) => result,
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.value(py)
                    .is_instance(&subprocess.getattr("SubprocessError")?)? =>
        {
            let log = py
                .import("logging")?
                .call_method1("getLogger", ("strix.tools.threat_model.tools",))?;
            let kwargs = PyDict::new(py);
            kwargs.set_item("exc_info", e.value(py))?;
            log.call_method(
                "debug",
                (
                    "git %s failed in %s",
                    PyList::new(py, args.iter().copied())?,
                    repo,
                ),
                Some(&kwargs),
            )?;
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if !result.getattr("returncode")?.eq(0)? {
        return Ok(None);
    }
    let value = result
        .getattr("stdout")?
        .call_method0("strip")?
        .extract::<String>()?;
    Ok((!value.is_empty()).then_some(value))
}

#[pyfunction]
fn _local_directory<'p>(py: Python<'p>, target: &str) -> PyResult<Option<Obj<'p>>> {
    if target.contains("://") {
        return Ok(None);
    }
    let path = py.import("pathlib")?.call_method1("Path", (target,))?;
    let dir = match path
        .call_method0("expanduser")
        .and_then(|v| v.call_method0("resolve"))
    {
        Err(e) if e.is_instance_of::<PyOSError>(py) => return Ok(None),
        other => other?,
    };
    Ok(dir.call_method0("is_dir")?.is_truthy()?.then_some(dir))
}

fn parts<'p>(py: Python<'p>, target: &str) -> PyResult<Obj<'p>> {
    let url = if target.contains("://") {
        target.to_owned()
    } else {
        format!("//{target}")
    };
    py.import("urllib.parse")?.call_method1("urlsplit", (url,))
}

fn authority(url: &Obj<'_>) -> PyResult<String> {
    let Some(host) = url.getattr("hostname")?.extract::<Option<String>>()? else {
        return Ok(String::new());
    };
    if host.is_empty() {
        return Ok(host);
    }
    let port = url
        .getattr("port")?
        .extract::<Option<u16>>()?
        .filter(|n| *n != 0);
    let scheme = url.getattr("scheme")?.extract::<String>()?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "" | "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let host = host.to_lowercase();
    Ok(match port.or(default) {
        Some(n) => format!("{host}:{n}"),
        None => host,
    })
}

#[pyfunction]
fn _remote_authority(py: Python<'_>, target: &str) -> PyResult<String> {
    authority(&parts(py, target)?)
}

#[pyfunction]
fn _normalize_remote_target(py: Python<'_>, target: &str) -> PyResult<String> {
    let url = parts(py, target)?;
    let key = authority(&url)?;
    if key.is_empty() {
        return py
            .import("re")?
            .call_method1("sub", (r"\s+", " ", target.to_lowercase()))?
            .call_method0("strip")?
            .extract();
    }
    let path = url.getattr("path")?.extract::<String>()?;
    Ok(format!("{key}{}", path.trim_end_matches('/')))
}

fn without_suffix(mut value: String) -> String {
    if value.ends_with(".git") {
        value.truncate(value.len() - 4);
    }
    value
}

#[pyfunction]
fn _normalize_git_remote(py: Python<'_>, remote: &str) -> PyResult<String> {
    let raw = strip(remote);
    let url = if let Some((_, rest)) = raw.split_once("://") {
        format!("https://{rest}")
    } else {
        let scp = py.import("re")?.call_method1(
            "match",
            (r"^(?:[^@/]+@)?(?P<host>[^:/]+):(?P<path>.+)$", raw),
        )?;
        if scp.is_none() {
            raw.to_owned()
        } else {
            let host = scp.get_item("host")?.extract::<String>()?;
            let path = scp.get_item("path")?.extract::<String>()?;
            format!("https://{host}/{}", path.trim_start_matches('/'))
        }
    };
    Ok(without_suffix(_normalize_remote_target(py, &url)?))
}

#[pyfunction]
pub(super) fn _target_identity(py: Python<'_>, target: &str) -> PyResult<String> {
    let Some(dir) = _local_directory(py, target)? else {
        return Ok(without_suffix(_normalize_remote_target(py, target)?));
    };
    if let Some(remote) = git(py, &dir, &["config", "--get", "remote.origin.url"])? {
        return _normalize_git_remote(py, &remote);
    }
    match git(py, &dir, &["rev-parse", "--show-toplevel"])? {
        Some(root) => Ok(root),
        None => dir.str()?.extract(),
    }
}

#[pyfunction]
fn _snap_to_scan_target(py: Python<'_>, raw: &str, scan_targets: Vec<String>) -> PyResult<String> {
    let id = _target_identity(py, raw)?;
    // Validate every key even when the first entry matches. A malformed
    // later entry must not silently disappear from the saved scope.
    let mut exact = false;
    for item in &scan_targets {
        exact |= _target_identity(py, item)? == id;
    }
    if exact {
        return Ok(raw.into());
    }
    let host = _remote_authority(py, raw)?;
    if !host.is_empty() {
        // Paths distinguish multiple documents on a shared host.
        let mut found = None;
        for item in scan_targets {
            if _remote_authority(py, &item)? == host {
                if found.is_some() {
                    return Ok(raw.into());
                }
                found = Some(item);
            }
        }
        return Ok(found.unwrap_or_else(|| raw.into()));
    }
    if let Some(dir) = _local_directory(py, raw)? {
        for item in scan_targets {
            if let Some(other) = _local_directory(py, &item)? {
                if dir.eq(other)? {
                    return Ok(item);
                }
            }
        }
    }
    Ok(raw.into())
}

#[pyfunction(signature=(target,scan_targets=None))]
pub(super) fn _resolve_target(
    py: Python<'_>,
    target: Option<&str>,
    scan_targets: Option<Vec<String>>,
) -> PyResult<(Option<String>, Option<String>)> {
    let raw = strip(target.unwrap_or_default());
    let mut known = scan_targets.unwrap_or_default();
    known.retain(|v| !strip(v).is_empty());
    if raw.is_empty() {
        if known.len() == 1 {
            return Ok((known.pop(), None));
        }
        let mut message = String::from(concat!(
            "target cannot be empty - pass the host, URL, application, or ",
            "repository path this model describes"
        ));
        if !known.is_empty() {
            message.push_str(". This scan is scoped to: ");
            message.push_str(&known.join(", "));
        }
        return Ok((None, Some(message)));
    }
    let value = if known.is_empty() {
        raw.into()
    } else {
        _snap_to_scan_target(py, raw, known)?
    };
    Ok((Some(value), None))
}

pub(super) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(_local_directory, m)?)?;
    m.add_function(wrap_pyfunction!(_remote_authority, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize_remote_target, m)?)?;
    m.add_function(wrap_pyfunction!(_normalize_git_remote, m)?)?;
    m.add_function(wrap_pyfunction!(_target_identity, m)?)?;
    m.add_function(wrap_pyfunction!(_snap_to_scan_target, m)?)?;
    m.add_function(wrap_pyfunction!(_resolve_target, m)?)
}

#[test]
fn document_keys_strip_credentials_and_preserve_distinct_paths() -> PyResult<()> {
    Python::attach(|py| {
        for s in [
            "git@example.invalid:Team/Doc.git",
            "ssh://git@example.invalid/Team/Doc",
            "https://name:token@EXAMPLE.invalid/Team/Doc.git/",
        ] {
            assert_eq!(
                _normalize_git_remote(py, s)?,
                "example.invalid:443/Team/Doc"
            );
        }
        let raw = "https://example.invalid/c";
        let invalid = vec![raw.into(), "https://example.invalid:bad".into()];
        assert!(_snap_to_scan_target(py, raw, invalid)
            .unwrap_err()
            .is_instance_of::<pyo3::exceptions::PyValueError>(py));
        let one = vec!["example.invalid/a".to_string()];
        assert_eq!(_snap_to_scan_target(py, raw, one)?, "example.invalid/a");
        assert_eq!(
            _snap_to_scan_target(
                py,
                raw,
                vec!["example.invalid/a".into(), "example.invalid/b".into()]
            )?,
            raw
        );
        Ok(())
    })
}
