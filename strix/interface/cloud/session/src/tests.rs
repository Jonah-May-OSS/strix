use super::*;

#[test]
fn scope_commands_require_exactly_one_mode() -> PyResult<()> {
    Python::attach(|py| {
        let parser = cloud_parser(py, "test", None)?;
        options::run_scopes_set(&parser)?;
        options::common(&parser)?;
        for args in [vec![], vec!["minimal", "--scopes", "read"], vec!["invalid"]] {
            let e = parser.call_method1("parse_args", (args,)).unwrap_err();
            assert!(e.is_instance(py, &http(py)?.getattr("CloudError")?));
        }
        let args = parser.call_method1("parse_args", (vec!["--scopes", "read", "write"],))?;
        assert!(args.getattr("profile")?.is_none());
        assert_eq!(
            args.getattr("scopes")?.extract::<Vec<String>>()?,
            ["read", "write"]
        );
        Ok(())
    })
}
