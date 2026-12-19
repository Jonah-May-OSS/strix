use pyo3::{prelude::*, types::PyDict};

#[test]
fn config_hides_secrets_and_validates_required_fields() -> PyResult<()> {
    Python::attach(|py| {
        let config = py.import("strix.tools.mcp.config")?;
        let input = PyDict::new(py);
        input.set_item("token", "private-example")?;
        let auth = config.getattr("BearerAuth")?.call((), Some(&input))?;
        assert!(!auth.repr()?.to_string().contains("private-example"));
        let model = config.getattr("McpConnectionConfig")?;
        input.clear();
        input.set_item("name", "example")?;
        for kind in ["http", "stdio"] {
            input.set_item("transport", kind)?;
            let error = model.call((), Some(&input)).unwrap_err();
            assert!(error.to_string().contains("requires"));
        }
        Ok(())
    })
}

#[test]
fn diagnostics_are_immutable_and_exclude_exception_text() -> PyResult<()> {
    Python::attach(|py| {
        let module = py.import("strix.tools.mcp.failures")?;
        let err = py
            .import("builtins")?
            .call_method1("ValueError", ("private-example",))?;
        let info = module.call_method1("classify", (err,))?;
        assert!(!info.repr()?.to_string().contains("private-example"));
        assert!(info.getattr("kind")?.eq("unknown")?);
        assert!(info.setattr("kind", "auth").is_err());
        assert!(module
            .call_method1(
                "FailureInfo",
                ("unknown", py.None(), "unclassified ValueError")
            )?
            .eq(info)?);
        Ok(())
    })
}
