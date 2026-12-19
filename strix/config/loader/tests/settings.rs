//! Exercise the installed loader and local settings worker using temporary files.
//! Substitute a private Python environment mapping so no real settings are persisted.
use pyo3::{prelude::*, types::PyDict};
use serde_json::{json, Value};
use std::{fs, path::Path, sync::Mutex};

struct Fixture<'p> {
    loader: Bound<'p, PyModule>,
    env: Bound<'p, PyDict>,
    path: Bound<'p, PyAny>,
    file: std::path::PathBuf,
}
impl<'p> Fixture<'p> {
    fn reset(&self, saved: Value, env: Value) -> PyResult<()> {
        self.env.clear();
        if let Some(binary) = std::env::var_os("STRIX_REPORT_BIN") {
            self.env.set_item("STRIX_REPORT_BIN", binary)?;
        }
        for (key, value) in env.as_object().unwrap() {
            self.env.set_item(key, value.as_str().unwrap())?;
        }
        if saved.is_null() {
            if self.file.exists() {
                fs::remove_file(&self.file)?;
            }
        } else {
            fs::write(&self.file, json!({"env":saved}).to_string())?;
        }
        self.apply(&self.file)
    }
    fn apply(&self, file: &Path) -> PyResult<()> {
        let path = self
            .loader
            .py()
            .import("pathlib")?
            .call_method1("Path", (file,))?;
        self.loader.call_method1("apply_config_override", (path,))?;
        Ok(())
    }
    fn load(&self) -> PyResult<Bound<'p, PyAny>> {
        self.loader.call_method0("load_settings")
    }
    fn persist(&self) -> PyResult<()> {
        self.loader.call_method0("persist_current")?;
        Ok(())
    }
    fn check(&self, expected: Value) -> PyResult<()> {
        self.persist()?;
        let actual: Value = serde_json::from_slice(&fs::read(&self.file)?).unwrap();
        assert_eq!(actual, json!({"env":expected}));
        Ok(())
    }
    fn read(&self) -> PyResult<Value> {
        let result = self
            .loader
            .call_method1("_read_json_overrides", (&self.path,))?;
        let encoded = self
            .loader
            .py()
            .import("json")?
            .call_method1("dumps", (result,))?
            .extract::<String>()?;
        Ok(serde_json::from_str(&encoded).unwrap())
    }
}

fn fixture(test: impl FnOnce(&Fixture<'_>) -> PyResult<()>) -> PyResult<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir()?;
    Python::attach(|py| {
        let loader = py.import("strix.config.loader")?;
        let os = py.import("os")?;
        let original = os.getattr("environ")?;
        let policy = loader.getattr("local_policy")?;
        let file = dir.path().join("settings.json");
        let path = py.import("pathlib")?.call_method1("Path", (&file,))?;
        let f = Fixture {
            loader,
            env: PyDict::new(py),
            file,
            path,
        };
        os.setattr("environ", &f.env)?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(&f)));
        os.setattr("environ", original)?;
        f.loader.setattr("local_policy", policy)?;
        f.loader.setattr("_override", py.None())?;
        f.loader.setattr("_cached", py.None())?;
        result.unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

#[test]
fn aliases_respect_environment_and_nested_settings() -> PyResult<()> {
    fixture(|f| {
        for (file, env, expected) in [
            (
                json!({"STRIX_LLM":"my-model","PERPLEXITY_API_KEY":"pk"}),
                json!({}),
                json!({"llm":{"model":"my-model"},"integrations":{"perplexity_api_key":"pk"}}),
            ),
            (
                json!({"EXA_API_KEY":"exa-key","STRIX_WEB_SEARCH_PROVIDER":"exa"}),
                json!({}),
                json!({"integrations":{"exa_api_key":"exa-key","web_search_provider":"exa"}}),
            ),
            (
                json!({"STRIX_LLM":"file"}),
                json!({"STRIX_LLM":"env"}),
                json!({}),
            ),
            (
                json!({"STRIX_LLM":"file"}),
                json!({"strix_llm":"env"}),
                json!({}),
            ),
            (
                json!({"LLM_API_KEY":"file"}),
                json!({"OPENAI_API_KEY":"env"}),
                json!({}),
            ),
            (
                json!({"OPENAI_API_KEY":"file"}),
                json!({}),
                json!({"llm":{"api_key":"file"}}),
            ),
        ] {
            f.reset(file, env)?;
            assert_eq!(f.read()?, expected);
        }
        Ok(())
    })
}

#[test]
fn validation_and_override_cache() -> PyResult<()> {
    fixture(|f| {
        let py = f.loader.py();
        let context = py
            .import("strix.config.settings")?
            .getattr("ContextSettings")?;
        let args = PyDict::new(py);
        args.set_item("STRIX_TOOL_OUTPUT_MAX_BYTES", 64)?;
        let validation = py.import("pydantic")?.getattr("ValidationError")?;
        assert!(context
            .call((), Some(&args))
            .unwrap_err()
            .is_instance(py, &validation));
        args.set_item("STRIX_TOOL_OUTPUT_MAX_BYTES", 1024)?;
        assert!(context
            .call((), Some(&args))?
            .getattr("tool_output_max_bytes")?
            .eq(1024)?);
        f.reset(
            json!({"STRIX_LLM":"first","PERPLEXITY_API_KEY":"pk"}),
            json!({}),
        )?;
        let settings = f.load()?;
        assert!(settings.getattr("llm")?.getattr("model")?.eq("first")?);
        assert!(settings
            .getattr("integrations")?
            .getattr("perplexity_api_key")?
            .eq("pk")?);
        assert!(settings.is(f.load()?));
        let next = f.file.with_file_name("second.json");
        fs::write(&next, br#"{"env":{"STRIX_LLM":"second"}}"#)?;
        f.apply(&next)?;
        assert!(f.load()?.getattr("llm")?.getattr("model")?.eq("second")?);
        Ok(())
    })
}

#[test]
fn persisted_environment_and_empty_aliases() -> PyResult<()> {
    fixture(|f| {
        f.reset(Value::Null, json!({"STRIX_LLM":"persisted-model"}))?;
        f.check(json!({"STRIX_LLM":"persisted-model"}))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&f.file)?.permissions().mode() & 0o777, 0o600);
        }
        let saved = json!({"STRIX_LLM":"file-model","PERPLEXITY_API_KEY":"old"});
        f.reset(saved.clone(), json!({"PERPLEXITY_API_KEY":"new"}))?;
        f.check(json!({"STRIX_LLM":"file-model","PERPLEXITY_API_KEY":"new"}))?;
        f.reset(saved, json!({"PERPLEXITY_API_KEY":""}))?;
        f.check(json!({"STRIX_LLM":"file-model"}))?;
        f.reset(
            json!({"OPENAI_API_KEY":"old"}),
            json!({"LLM_API_KEY":"new"}),
        )?;
        f.check(json!({"LLM_API_KEY":"new"}))?;
        let other = json!({"PERPLEXITY_API_KEY":"pplx"});
        f.reset(
            other.clone(),
            json!({"LLM_API_KEY":"","OPENAI_API_KEY":"sibling"}),
        )?;
        assert!(f.load()?.getattr("llm")?.getattr("api_key")?.eq("")?);
        f.check(other)?;
        f.reset(Value::Null, json!({"STRIX_LLM":"env-model"}))?;
        fs::write(&f.file, "{not json")?;
        f.check(json!({"STRIX_LLM":"env-model"}))
    })
}

#[test]
fn linked_settings_never_mix_connections() -> PyResult<()> {
    fixture(|f| {
        let saved = json!({"STRIX_LLM":"file-model","LLM_API_KEY":"file-key"});
        for env in [
            json!({}),
            json!({"STRIX_LLM":"file-model"}),
            json!({"LLM_API_KEY":"file-key","OPENAI_API_KEY":"unrelated"}),
        ] {
            f.reset(saved.clone(), env)?;
            let llm = f.load()?.getattr("llm")?;
            assert!(llm.getattr("model")?.eq("file-model")?);
            assert!(llm.getattr("api_key")?.eq("file-key")?);
            f.check(saved.clone())?;
        }
        f.reset(saved.clone(), json!({"LLM_API_KEY":"new-key"}))?;
        assert!(f.load()?.getattr("llm")?.getattr("model")?.is_none());
        f.check(json!({"LLM_API_KEY":"new-key"}))?;
        f.reset(saved, json!({"STRIX_EFFORT_LLMS":"low,high"}))?;
        let llm = f.load()?.getattr("llm")?;
        assert!(llm.getattr("model")?.eq("file-model")?);
        assert!(llm.getattr("api_key")?.eq("file-key")?);
        assert_eq!(
            llm.getattr("effort_models")?.extract::<Vec<String>>()?,
            ["low", "high"]
        );
        f.check(json!({"STRIX_LLM":"file-model","LLM_API_KEY":"file-key","STRIX_EFFORT_LLMS":"low,high"}))?;
        f.reset(json!({"STRIX_LLM":"old","STRIX_EFFORT_LLMS":"low,high","LLM_API_KEY":"key","LLM_API_BASE":"http://file-base","PERPLEXITY_API_KEY":"pplx"}),json!({"STRIX_LLM":"new"}))?;
        let llm = f.load()?.getattr("llm")?;
        assert!(llm.getattr("model")?.eq("new")?);
        assert!(llm.getattr("api_key")?.is_none() && llm.getattr("api_base")?.is_none());
        assert!(llm.getattr("effort_models")?.is_empty()?);
        f.check(json!({"STRIX_LLM":"new","PERPLEXITY_API_KEY":"pplx"}))
    })
}

#[test]
fn object_settings_round_trip_without_decoding_strings() -> PyResult<()> {
    fixture(|f| {
        let py = f.loader.py();
        for (key, section, field) in [
            ("LLM_EXTRA_HEADERS", "llm", "extra_headers"),
            ("LLM_EXTRA_BODY", "llm", "extra_body"),
            ("DEDUPE_LLM_EXTRA_HEADERS", "dedupe", "extra_headers"),
            ("DEDUPE_LLM_EXTRA_BODY", "dedupe", "extra_body"),
        ] {
            f.reset(Value::Null, json!({(key):r#"{"X-Tenant":"acme"}"#}))?;
            f.load()?;
            f.persist()?;
            f.env.del_item(key)?;
            f.apply(&f.file)?;
            let actual = f.load()?.getattr(section)?.getattr(field)?;
            assert!(actual.eq(py
                .import("json")?
                .call_method1("loads", (r#"{"X-Tenant":"acme"}"#,))?)?);
        }
        f.reset(json!({"LLM_EXTRA_BODY":{"service_tier":"flex"}}), json!({}))?;
        let body = f.load()?.getattr("llm")?.getattr("extra_body")?;
        assert!(body.len()? == 1 && body.get_item("service_tier")?.eq("flex")?);
        f.reset(json!({"LLM_EXTRA_BODY":"not json"}), json!({}))?;
        assert!(f
            .load()
            .unwrap_err()
            .is_instance(py, &py.import("pydantic")?.getattr("ValidationError")?));
        let literal = r#"{"not": "decoded"}"#;
        f.reset(json!({"STRIX_LLM":literal}), json!({}))?;
        assert!(f.load()?.getattr("llm")?.getattr("model")?.eq(literal)?);
        Ok(())
    })
}

#[test]
fn read_only_policy_receives_presence_without_private_values() -> PyResult<()> {
    fixture(|f| {
        f.reset(
            json!({}),
            json!({"UNRELATED_SECRET":"unrelated","LLM_EXTRA_HEADERS":r#"{"X-Private":"hidden"}"#}),
        )?;
        let py = f.loader.py();
        let observer = py.import("unittest.mock")?.call_method0("Mock")?;
        observer.setattr("return_value", PyDict::new(py))?;
        f.loader.setattr("local_policy", &observer)?;
        assert_eq!(f.read()?, json!({}));
        observer.call_method0("assert_called_once")?;
        let calls = observer.getattr("call_args")?.repr()?.to_string();
        for secret in ["UNRELATED_SECRET", "unrelated", "X-Private", "hidden"] {
            assert!(!calls.contains(secret));
        }
        Ok(())
    })
}
