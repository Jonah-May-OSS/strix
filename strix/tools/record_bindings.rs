//! Common SDK bindings for independent local record stores.
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};
pub type Module<'p> = Bound<'p, PyModule>;
pub type Obj<'p> = Bound<'p, PyAny>;

// Each store uses a subset of the shared SDK field vocabulary.
#[allow(dead_code)]
pub enum Field {
    Required,
    OptionalText,
    General,
    EmptyText,
    Flag,
    Tags,
    Identifiers,
    Details,
}

pub fn setup<'p>(parent: &Module<'p>, store: &str) -> PyResult<Module<'p>> {
    let py = parent.py();
    let package = parent.name()?;
    let name = format!("{package}.tools");
    let m = PyModule::new(py, &name)?;
    m.setattr("__package__", package)?;
    let storage = py.import("strix.storage")?;
    let logger = py.import("logging")?.call_method1("getLogger", (&name,))?;
    let mirror = storage.call_method1("RecordMirror", (store, logger))?;
    m.add(
        format!("hydrate_{store}_from_disk").as_str(),
        mirror.getattr("hydrate")?,
    )?;
    m.add("_store", mirror)?;
    m.add("uuid", py.import("uuid")?)?;
    m.add("storage", storage)?;
    m.add_function(wrap_pyfunction!(super::dispatch, &m)?)?;
    Ok(m)
}

#[allow(dead_code)] // Some stores supply explicit SDK validation options.
pub fn expose(m: &Module<'_>, name: &str, fields: &[(&str, Field)], doc: &str) -> PyResult<()> {
    expose_schema(m, name, fields, doc, true)
}

pub fn expose_schema(
    m: &Module<'_>,
    name: &str,
    fields: &[(&str, Field)],
    doc: &str,
    strict: bool,
) -> PyResult<()> {
    let py = m.py();
    let params = PyList::empty(py);
    let text = py.get_type::<PyString>().into_any();
    let optional = py.import("typing")?.getattr("Optional")?;
    for (key, kind) in fields {
        let (hint, default) = match kind {
            Field::Required => (
                text.clone(),
                py.import("inspect")?
                    .getattr("Parameter")?
                    .getattr("empty")?,
            ),
            Field::OptionalText => (optional.get_item(&text)?, py.None().into_bound(py)),
            Field::Identifiers => (
                py.get_type::<PyList>().get_item(&text)?,
                py.import("inspect")?
                    .getattr("Parameter")?
                    .getattr("empty")?,
            ),
            Field::Details => {
                let map = py.get_type::<pyo3::types::PyDict>();
                let attributes = map.get_item((&text, py.import("typing")?.getattr("Any")?))?;
                (
                    optional.get_item(map.get_item((&text, attributes))?)?,
                    py.None().into_bound(py),
                )
            }
            Field::Tags => (
                optional.get_item(py.get_type::<PyList>().get_item(&text)?)?,
                py.None().into_bound(py),
            ),
            Field::General => (text.clone(), PyString::new(py, "general").into_any()),
            Field::EmptyText => (text.clone(), PyString::new(py, "").into_any()),
            Field::Flag => (
                py.get_type::<pyo3::types::PyBool>().into_any(),
                false.into_pyobject(py)?.to_owned().into_any(),
            ),
        };
        params.append((*key, hint, default))?;
    }
    let opts = pyo3::types::PyDict::new(py);
    opts.set_item("strict", strict)?;
    let tool = py.import("strix.tools._record_tool")?.call_method(
        "record_tool",
        (name, doc, params, m.getattr("dispatch")?),
        Some(&opts),
    )?;
    m.add(name, tool)
}

pub fn publish(parent: &Module<'_>, m: &Module<'_>) -> PyResult<()> {
    parent.add("tools", m)?;
    parent
        .py()
        .import("sys")?
        .getattr("modules")?
        .set_item(m.name()?, m)
}

#[cfg(test)]
#[allow(dead_code)]
pub fn invoke<'p>(m: &Module<'p>, name: &str, input: &str) -> PyResult<Obj<'p>> {
    invoke_schema(m, name, input, true)
}

#[cfg(test)]
pub fn invoke_schema<'p>(
    m: &Module<'p>,
    name: &str,
    input: &str,
    strict: bool,
) -> PyResult<Obj<'p>> {
    use pyo3::types::PyDict;
    let py = m.py();
    let ctx = PyDict::new(py);
    let data = PyDict::new(py);
    data.set_item("agent_id", "local")?;
    ctx.set_item("context", data)?;
    ctx.set_item("tool_name", name)?;
    ctx.set_item("tool_call_id", "test")?;
    ctx.set_item("tool_arguments", input)?;
    let wrapper = py
        .import("agents.tool_context")?
        .getattr("ToolContext")?
        .call((), Some(&ctx))?;
    let tool = m.getattr(name)?;
    assert!(tool.getattr("timeout_seconds")?.eq(30)?);
    assert_eq!(tool.getattr("strict_json_schema")?.is_truthy()?, strict);
    let action = tool.call_method1("on_invoke_tool", (wrapper, input))?;
    let raw = py.import("asyncio")?.call_method1("run", (action,))?;
    let result = py.import("json")?.call_method1("loads", (raw,))?;
    assert!(result.get_item("success")?.is_truthy()?, "{name}: {result}");
    Ok(result)
}
