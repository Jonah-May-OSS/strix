use pyo3::{prelude::*, types::PyDict};

#[test]
fn settings_preserve_aliases_validation_and_independent_defaults() -> PyResult<()> {
    Python::attach(|py| {
        let llm = py.import("strix.config.settings")?.getattr("LlmSettings")?;
        let input = PyDict::new(py);
        input.set_item("STRIX_REASONING_EFFORT", "LOW")?;
        input.set_item("LLM_API_KEY", "private-example")?;
        input.set_item("STRIX_EFFORT_LLMS", "one, two")?;
        let first = llm.call((), Some(&input))?;
        assert!(first.getattr("reasoning_effort")?.eq("low")?);
        assert!(!first.repr()?.to_string().contains("private-example"));
        assert_eq!(
            first.getattr("effort_models")?.extract::<Vec<String>>()?,
            ["one", "two"]
        );
        let schema = llm.call_method0("model_json_schema")?;
        assert!(schema
            .get_item("properties")?
            .contains("STRIX_REASONING_EFFORT")?);
        input.set_item("STRIX_REASONING_EFFORT", "invalid")?;
        assert!(llm.call((), Some(&input)).is_err());
        let settings = py.import("strix.config.settings")?.getattr("Settings")?;
        let a = settings.call0()?;
        let b = settings.call0()?;
        assert!(!a.getattr("llm")?.is(&b.getattr("llm")?));
        Ok(())
    })
}
