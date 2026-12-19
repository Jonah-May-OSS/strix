//! Exercise the installed extension against the bundled catalog and SDK doubles.
use pyo3::{prelude::*, types::PyDict};
use std::sync::Mutex;

type Module<'p> = Bound<'p, PyModule>;
fn catalog(
    test: impl for<'p> FnOnce(Python<'p>, &Module<'p>, &Module<'p>) -> PyResult<()>,
) -> PyResult<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Python::attach(|py| {
        let budget = py.import("strix.llm.context_budget")?;
        let sdk = py.import("litellm")?;
        let metadata = sdk.getattr("get_model_info")?;
        let counter = sdk.getattr("token_counter")?;
        let cache = budget.getattr("_model_info")?;
        cache.call_method0("cache_clear")?;
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(py, &budget, &sdk)));
        sdk.setattr("get_model_info", metadata)?;
        sdk.setattr("token_counter", counter)?;
        cache.call_method0("cache_clear")?;
        result.unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

#[test]
fn catalog_supports_bare_and_qualified_names() -> PyResult<()> {
    catalog(|_, budget, _| {
        for name in ["gpt-4o", "openai/gpt-4o"] {
            assert!(budget
                .call_method1("context_window", (name,))?
                .eq(128_000)?);
        }
        Ok(())
    })
}

#[test]
fn subscription_uses_only_the_slug_and_reuses_cached_metadata() -> PyResult<()> {
    catalog(|py, budget, sdk| {
        let getter = py.import("unittest.mock")?.call_method0("Mock")?;
        let info = PyDict::new(py);
        info.set_item("max_input_tokens", 1_050_000)?;
        info.set_item("max_output_tokens", 128_000)?;
        getter.setattr("return_value", info)?;
        sdk.setattr("get_model_info", &getter)?;
        let model = "chatgpt/gpt-5.6-luna";
        assert!(budget
            .call_method1("context_window", (model,))?
            .eq(1_050_000)?);
        assert!(budget.call_method1("output_limit", (model,))?.eq(128_000)?);
        getter.call_method1("assert_called_once_with", ("gpt-5.6-luna",))?;
        Ok(())
    })
}

#[test]
fn unmapped_model_uses_configured_input_and_default_output() -> PyResult<()> {
    catalog(|py, budget, sdk| {
        let getter = py.import("unittest.mock")?.call_method0("Mock")?;
        getter.setattr("side_effect", py.import("builtins")?.getattr("ValueError")?)?;
        sdk.setattr("get_model_info", getter)?;
        let fallback = py
            .import("strix.config")?
            .call_method0("load_settings")?
            .getattr("context")?
            .getattr("fallback_context_tokens")?;
        let model = "totally-made-up-model";
        assert!(budget
            .call_method1("context_window", (model,))?
            .eq(fallback)?);
        assert!(budget.call_method1("output_limit", (model,))?.eq(8192)?);
        Ok(())
    })
}

#[test]
fn tokenizer_is_skipped_for_empty_text_and_counts_bytes_on_failure() -> PyResult<()> {
    catalog(|py, budget, sdk| {
        let counter = py.import("unittest.mock")?.call_method0("Mock")?;
        counter.setattr(
            "side_effect",
            py.import("builtins")?.getattr("RuntimeError")?,
        )?;
        sdk.setattr("token_counter", &counter)?;
        assert!(budget.call_method1("count_tokens", ("gpt-4o", ""))?.eq(0)?);
        counter.call_method0("assert_not_called")?;
        for text in ["x".repeat(400), "😀".repeat(10)] {
            assert!(budget
                .call_method1("count_tokens", ("weird-model", &text))?
                .eq(text.len())?);
        }
        Ok(())
    })
}

#[test]
fn provider_exports_reference_the_native_classifier() -> PyResult<()> {
    Python::attach(|py| {
        let errors = py.import("strix.llm.provider_errors")?;
        let literal = py
            .import("typing")?
            .getattr("Literal")?
            .get_item("provider_quota")?;
        assert!(errors.getattr("ProviderFailure")?.eq(literal)?);
        let classifier = py
            .import("strix.telemetry.diagnostics")?
            .getattr("classify_provider_failure")?;
        assert!(errors.getattr("classify_provider_failure")?.is(classifier));
        Ok(())
    })
}
