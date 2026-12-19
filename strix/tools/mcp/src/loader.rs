//! Local settings only. Reading a profile never opens a connection.
use pyo3::{
    exceptions::PyOSError,
    prelude::*,
    types::{PyDict, PyList},
};
use std::collections::BTreeSet;

type Obj<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;

fn environment<'p>(py: Python<'p>, key: &str) -> PyResult<Obj<'p>> {
    py.import("os")?
        .getattr("environ")?
        .call_method1("get", (key, ""))
}

fn source<'p>(m: &Module<'p>, path: Option<&Obj<'p>>) -> PyResult<Obj<'p>> {
    if let Some(path) = path {
        return Ok(path.clone());
    }
    let override_path = environment(m.py(), "STRIX_MCP_CONFIG")?;
    if override_path.is_truthy()? {
        m.py()
            .import("pathlib")?
            .call_method1("Path", (override_path,))
    } else {
        // Defer home-directory resolution until a profile is requested.
        m.py()
            .import("pathlib")?
            .getattr("Path")?
            .call_method0("home")?
            .call_method1("joinpath", (".strix", "mcp-servers.json"))
    }
}

fn names(value: &str) -> BTreeSet<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn selected(name: &str, only: &BTreeSet<String>, exclude: &BTreeSet<String>) -> bool {
    (only.is_empty() || only.contains(name)) && !exclude.contains(name)
}

#[pyfunction(pass_module,signature=(path=None))]
fn load_user_mcp_configs<'p>(
    m: &Module<'p>,
    path: Option<&Obj<'p>>,
) -> PyResult<Bound<'p, PyList>> {
    let py = m.py();
    let result = PyList::empty(py);
    let path = source(m, path)?;
    if !path.call_method0("exists")?.is_truthy()? {
        return Ok(result);
    }
    let log = m.getattr("logger")?;
    let json = py.import("json")?;
    let raw = path
        .call_method1("read_text", ("utf-8",))
        .and_then(|text| json.call_method1("loads", (text,)));
    let raw = match raw {
        Ok(v) => v,
        Err(err)
            if err.is_instance_of::<PyOSError>(py)
                || err
                    .value(py)
                    .is_instance(&json.getattr("JSONDecodeError")?)? =>
        {
            let kw = PyDict::new(py);
            kw.set_item("exc_info", err.value(py))?;
            log.call_method(
                "exception",
                ("Could not read MCP config at %s; ignoring it", &path),
                Some(&kw),
            )?;
            return Ok(result);
        }
        Err(err) => return Err(err),
    };
    let Ok(entries) = raw.cast::<PyList>() else {
        log.call_method1(
            "warning",
            ("MCP config at %s is not a JSON list; ignoring it", &path),
        )?;
        return Ok(result);
    };
    let model = m.getattr("McpConnectionConfig")?;
    let validation = py.import("pydantic")?.getattr("ValidationError")?;
    let mut available = BTreeSet::new();
    let only = names(&environment(py, "STRIX_MCP_ONLY")?.extract::<String>()?);
    let exclude = names(&environment(py, "STRIX_MCP_EXCLUDE")?.extract::<String>()?);
    for (index, entry) in entries.iter().enumerate() {
        let config = match model.call_method1("model_validate", (entry,)) {
            Ok(c) => c,
            Err(e) if e.value(py).is_instance(&validation)? => {
                // Pydantic's default rendering can include the complete input
                // dictionary, including authentication settings.
                let count = e.value(py).call_method0("error_count")?;
                log.call_method1(
                    "warning",
                    (
                        "Skipping invalid MCP server entry #%d in %s: %d validation error(s)",
                        index,
                        &path,
                        count,
                    ),
                )?;
                continue;
            }
            Err(e) => return Err(e),
        };
        let name = config.getattr("name")?.extract::<String>()?;
        if !available.insert(name.clone()) {
            log.call_method1("warning",("Ignoring MCP server %r: another connection already uses that name (names must be unique because they namespace the server's tools).",name))?;
        } else if selected(&name, &only, &exclude) {
            result.append(config)?;
        }
    }
    for key in only.union(&exclude) {
        if !available.contains(key) {
            log.call_method1(
                "warning",
                (
                    "MCP connection selection named %r, which is not configured; ignoring it",
                    key,
                ),
            )?;
        }
    }
    Ok(result)
}

pub(super) fn register(m: &Module<'_>, config: &Module<'_>) -> PyResult<()> {
    m.add(
        "McpConnectionConfig",
        config.getattr("McpConnectionConfig")?,
    )?;
    m.add(
        "logger",
        m.py()
            .import("logging")?
            .call_method1("getLogger", ("strix.tools.mcp.loader",))?,
    )?;
    m.add_function(wrap_pyfunction!(load_user_mcp_configs, m)?)
}

#[test]
fn exclusions_win_and_empty_items_are_ignored() {
    let only = names("a, b,, a ");
    let exclude = names(",b,");
    assert_eq!(only.len(), 2);
    assert!(selected("a", &only, &exclude));
    assert!(!selected("b", &only, &exclude));
    assert!(!selected("c", &only, &exclude));
    assert!(selected("c", &names(""), &exclude));
}

#[test]
fn malformed_rows_are_not_echoed_in_diagnostics() -> PyResult<()> {
    Python::attach(|py| {
        let config = py.import("strix.tools.mcp.config")?;
        let loader = PyModule::new(py, "test_loader")?;
        register(&loader, &config)?;
        let mock = py.import("unittest.mock")?.getattr("Mock")?;
        let log = mock.call0()?;
        loader.setattr("logger", &log)?;
        let path = mock.call0()?;
        path.getattr("read_text")?
            .setattr("return_value", r#"[{"private":"redaction-canary"}]"#)?;
        assert!(load_user_mcp_configs(&loader, Some(&path))?.is_empty());
        let warnings = log.getattr("warning")?.getattr("call_args_list")?;
        assert!(warnings.is_truthy()?);
        assert!(!warnings.str()?.to_string().contains("redaction-canary"));
        Ok(())
    })
}
