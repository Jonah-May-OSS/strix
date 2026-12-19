use super::*;
#[test]
fn uncertain_switch_has_retry_metadata_and_escaped_detail() -> PyResult<()> {
    Python::attach(|py| {
        let error = unknown(py, "network\x1b")?;
        let value = error.value(py);
        assert!(!value.str()?.contains("\x1b")?);
        let data = value.getattr("payload")?;
        for name in ["switch_outcome_unknown", "retry_safe"] {
            assert!(data.get_item(name)?.is_truthy()?);
        }
        Ok(())
    })
}

#[test]
fn profile_and_custom_scopes_are_exclusive() -> PyResult<()> {
    Python::attach(|py| {
        let parser = cloud_parser(py, "test", None)?;
        options::run_workspace_use(&parser)?;
        let e = parser
            .call_method1(
                "parse_args",
                (vec![
                    "team",
                    "--scopes",
                    "read",
                    "--scope-profile",
                    "minimal",
                ],),
            )
            .unwrap_err();
        assert!(e.is_instance(py, &http(py)?.getattr("CloudError")?));
        assert!(e.value(py).getattr("exit_code")?.eq(2)?);
        Ok(())
    })
}
