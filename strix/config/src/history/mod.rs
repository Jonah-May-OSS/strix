//! SDK transcript data, kept independent of provider and execution code.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};

mod arguments;
mod ids;
mod limits;

type Item<'p> = Bound<'p, PyAny>;
type Module<'p> = Bound<'p, PyModule>;
type History<'p> = (Bound<'p, PyList>, bool);

pub fn register(parent: &Module<'_>) -> PyResult<()> {
    let py = parent.py();
    let modules = py.import("sys")?.getattr("modules")?;
    for name in ["tool_call_arguments", "tool_call_ids", "tool_call_limits"] {
        let path = format!("strix.config.{name}");
        let module = PyModule::new(py, &path)?;
        module.setattr("__package__", "strix.config")?;
        match name {
            "tool_call_arguments" => arguments::register(&module)?,
            "tool_call_ids" => ids::register(&module)?,
            _ => limits::register(&module)?,
        }
        modules.set_item(path, &module)?;
        parent.add(name, module)?;
    }
    Ok(())
}

fn is_sdk_call(item: &Item<'_>) -> PyResult<bool> {
    item.is_instance(
        &item
            .py()
            .import("openai.types.responses")?
            .getattr("ResponseFunctionToolCall")?,
    )
}

// Preserve the original history objects, including SDK model metadata.
fn replace<'p>(item: &Item<'p>, field: &str, value: &str) -> PyResult<Item<'p>> {
    if let Ok(row) = item.cast::<PyDict>() {
        let copy = row.copy()?;
        copy.set_item(field, value)?;
        return Ok(copy.into_any());
    }
    let update = PyDict::new(item.py());
    update.set_item(field, value)?;
    let kwargs = PyDict::new(item.py());
    kwargs.set_item("update", update)?;
    item.call_method("model_copy", (), Some(&kwargs))
}

fn transform<'p>(
    input: &Item<'p>,
    f: impl FnOnce(&Item<'p>) -> PyResult<History<'p>>,
) -> PyResult<Item<'p>> {
    if !input.is_instance_of::<PyString>() {
        let (rows, changed) = f(input)?;
        if changed {
            return Ok(rows.into_any());
        }
    }
    Ok(input.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_repair_is_idempotent_and_keeps_the_original() -> PyResult<()> {
        Python::attach(|py| {
            let parent = PyModule::new(py, "config")?;
            register(&parent)?;
            let args = parent.getattr("tool_call_arguments")?;
            let ids = parent.getattr("tool_call_ids")?;
            let raw=py.import("json")?.call_method1("loads",(r#"[{"type":"function_call","arguments":"NaN"},{"type":"function_call_output"}]"#,))?;
            let valid = args.call_method1("repair_input", (&raw,))?;
            let paired = ids.call_method1("dedupe_input", (&valid,))?;
            assert!(!raw.get_item(0)?.contains("call_id")?);
            assert!(raw.get_item(0)?.get_item("arguments")?.eq("NaN")?);
            let call = paired.get_item(0)?;
            assert!(call
                .get_item("call_id")?
                .eq(paired.get_item(1)?.get_item("call_id")?)?);
            let value = args.call_method1("_loads_strict", (call.get_item("arguments")?,))?;
            assert!(value.get_item("malformed_arguments")?.eq("NaN")?);
            assert!(args.call_method1("repair_input", (&paired,))?.is(&paired));
            assert!(ids.call_method1("dedupe_input", (&paired,))?.is(&paired));
            Ok(())
        })
    }

    #[test]
    fn repeated_events_count_once_against_the_cap() -> PyResult<()> {
        Python::attach(|py| {
            let module = PyModule::new(py, "tool_call_limits")?;
            limits::register(&module)?;
            let limiter = module.call_method1("TurnToolCallLimiter", (1,))?;
            for (n, enabled) in [(i128::MIN, false), (0, false), (i128::MAX, true)] {
                let cap = module.call_method1("TurnToolCallLimiter", (n,))?;
                assert_eq!(cap.getattr("enabled")?.is_truthy()?, enabled);
            }
            let class = py
                .import("openai.types.responses")?
                .getattr("ResponseFunctionToolCall")?;
            let fields = PyDict::new(py);
            fields.set_item("type", "function_call")?;
            fields.set_item("name", "example")?;
            fields.set_item("arguments", "{}")?;
            for (id, allowed) in [("a", true), ("b", false), ("a", true), ("b", false)] {
                fields.set_item("call_id", id)?;
                let event = class.call_method("model_construct", (), Some(&fields))?;
                assert_eq!(
                    limiter.call_method1("allow", (event,))?.is_truthy()?,
                    allowed
                );
            }
            assert!(limiter.getattr("dropped")?.eq(1)?);
            Ok(())
        })
    }
}
