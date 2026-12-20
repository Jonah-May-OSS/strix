//! Public metadata and package exports. Resolve SDK modules on first access.
use pyo3::{exceptions::PyAttributeError, prelude::*};
mod auth;
#[path = "../../../await_sdk.rs"]
mod await_sdk;
mod config;
mod failures;
mod loader;
mod views;

const EXPORTS: &[(&str, &str)] = &[
    ("CALL_MCP_TOOL", "strix.tools.mcp.registry"),
    ("DESCRIBE_MCP_TOOL", "strix.tools.mcp.registry"),
    ("GET_MCP_TOOL_SCHEMA_TOOL", "strix.tools.mcp.registry"),
    ("MCP_DISPATCH_TOOLS", "strix.tools.mcp.registry"),
    ("MCP_REGISTRY_CONTEXT_KEY", "strix.tools.mcp.registry"),
    ("SEARCH_MCP_TOOLS_TOOL", "strix.tools.mcp.registry"),
    ("BearerAuth", "strix.tools.mcp.config"),
    ("ConnectedMcpServer", "strix.tools.mcp.client"),
    ("FailureInfo", "strix.tools.mcp.failures"),
    ("HttpStatusRecorder", "strix.tools.mcp.failures"),
    ("McpAuth", "strix.tools.mcp.config"),
    ("McpCallInfo", "strix.tools.mcp.registry"),
    ("McpConnectionConfig", "strix.tools.mcp.config"),
    ("McpConnectionEntry", "strix.tools.mcp.registry"),
    ("McpConnectionRequest", "strix.tools.mcp.registry"),
    ("McpConnectionStatus", "strix.tools.mcp.registry"),
    ("McpConnectionSummary", "strix.tools.mcp.registry"),
    ("McpConnectionUnavailableError", "strix.tools.mcp.session"),
    ("McpRegistry", "strix.tools.mcp.registry"),
    ("SupervisedMcpSession", "strix.tools.mcp.session"),
    ("attach_mcp_requests", "strix.tools.mcp.client"),
    ("call_mcp", "strix.tools.mcp.agent_tools"),
    ("classify", "strix.tools.mcp.failures"),
    ("connect_mcp_servers", "strix.tools.mcp.client"),
    ("describe_mcp", "strix.tools.mcp.agent_tools"),
    ("get_mcp_tool_schema", "strix.tools.mcp.agent_tools"),
    ("list_mcps", "strix.tools.mcp.agent_tools"),
    ("load_user_mcp_configs", "strix.tools.mcp.loader"),
    ("namespaced_tool_name", "strix.tools.mcp.naming"),
    ("resolve_mcp_call", "strix.tools.mcp.registry"),
    ("search_mcp_tools", "strix.tools.mcp.agent_tools"),
];

#[pyfunction(pass_module)]
fn __getattr__<'p>(m: &Bound<'p, PyModule>, name: &str) -> PyResult<Bound<'p, PyAny>> {
    let Some((_, source)) = EXPORTS.iter().find(|(key, _)| *key == name) else {
        return Err(PyAttributeError::new_err(name.to_owned()));
    };
    let value = m.py().import(*source)?.getattr(name)?;
    m.setattr(name, &value)?;
    Ok(value)
}

#[pyfunction(pass_module)]
fn __dir__(m: &Bound<'_, PyModule>) -> PyResult<Vec<String>> {
    let mut keys: Vec<String> = m.dict().keys().extract()?;
    keys.extend(EXPORTS.iter().map(|(name, _)| name.to_string()));
    keys.sort();
    keys.dedup();
    Ok(keys)
}

/// Format the display identifier only. Preserve each ASCII separator.
#[pyfunction]
fn namespaced_tool_name(connection: &str, tool: &str) -> String {
    connection
        .chars()
        .chain(['_'])
        .chain(tool.chars())
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[pymodule(gil_used = true)]
fn mcp(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    let modules = py.import("sys")?.getattr("modules")?;
    for name in ["naming", "config", "failures", "loader", "auth"] {
        let full = format!("strix.tools.mcp.{name}");
        let child = PyModule::new(py, &full)?;
        child.setattr("__package__", "strix.tools.mcp")?;
        match name {
            "auth" => auth::register(&child)?,
            "config" => config::register(&child)?,
            "failures" => failures::register(&child)?,
            "loader" => loader::register(&child, m.getattr("config")?.cast::<PyModule>()?)?,
            _ => {
                views::records(&child)?;
                child.add_function(wrap_pyfunction!(views::connection_views, &child)?)?;
                child.add_function(wrap_pyfunction!(namespaced_tool_name, &child)?)?;
            }
        }
        modules.set_item(&full, &child)?;
        m.add(name, child)?;
    }
    m.add_function(wrap_pyfunction!(__getattr__, m)?)?;
    m.add_function(wrap_pyfunction!(__dir__, m)?)?;
    m.add(
        "__all__",
        EXPORTS.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
    )
}

#[test]
fn display_names_replace_each_non_ascii_character() {
    assert_eq!(namespaced_tool_name("A b", "é.x-y_2"), "A_b___x-y_2");
}
