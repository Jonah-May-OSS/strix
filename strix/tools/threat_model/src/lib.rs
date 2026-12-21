//! Per-run Markdown records. Only the mirror owns persistence and locking.
//! Resolve caller metadata before scheduling potentially blocking file I/O.
#[path = "../../record_bindings.rs"]
mod bindings;
use bindings::*;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};

mod descriptions;

fn context<'p>(ctx: &Obj<'p>) -> PyResult<Bound<'p, PyDict>> {
    Ok(ctx
        .getattr("context")?
        .cast_into::<PyDict>()
        .unwrap_or_else(|_| PyDict::new(ctx.py())))
}

#[pyfunction]
fn _caller_agent_name<'p>(ctx: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let data = context(ctx)?;
    let Some(id) = data.get_item("agent_id")? else {
        return Ok(None);
    };
    let Some(owner) = data.get_item("coordinator")? else {
        return Ok(None);
    };
    if !id.is_instance_of::<PyString>()
        || !owner.is_instance(
            &ctx.py()
                .import("strix.core.agents")?
                .getattr("AgentCoordinator")?,
        )?
    {
        return Ok(None);
    }
    Ok(Some(owner.getattr("names")?.call_method1("get", (id,))?))
}

#[pyfunction]
fn _scan_targets<'p>(ctx: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let out = PyList::empty(ctx.py());
    if let Some(items) = context(ctx)?.get_item("scan_targets")? {
        if let Ok(list) = items.cast::<PyList>() {
            for item in list.iter() {
                if item.is_instance_of::<PyString>() && item.call_method0("strip")?.is_truthy()? {
                    out.append(item)?;
                }
            }
        }
    }
    Ok(out)
}

#[pyfunction]
fn render<'p>(operation: &Obj<'p>, fields: &Bound<'p, PyDict>) -> PyResult<Obj<'p>> {
    let py = operation.py();
    let value = operation.call((), Some(fields))?;
    let opts = PyDict::new(py);
    opts.set_item("ensure_ascii", false)?;
    opts.set_item("default", py.get_type::<PyString>())?;
    py.import("json")?
        .call_method("dumps", (value,), Some(&opts))
}

#[pyfunction(pass_module)]
fn dispatch<'p>(
    m: &Module<'p>,
    name: &str,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let method = match name {
        "get_threat_model" => "_get_impl",
        "save_threat_model" => "_save_impl",
        "amend_threat_model" => "_amend_impl",
        _ => return Err(pyo3::exceptions::PyKeyError::new_err(name.to_string())),
    };
    if method != "_get_impl" {
        fields.set_item("agent_name", _caller_agent_name(ctx)?)?;
    }
    fields.set_item("scan_targets", _scan_targets(ctx)?)?;
    m.py().import("asyncio")?.call_method1(
        "to_thread",
        (m.getattr("render")?, m.getattr(method)?, fields),
    )
}

#[pymodule(gil_used = true)]
fn threat_model(parent: &Module<'_>) -> PyResult<()> {
    let m = setup(parent, "threat_models")?;
    let mirror = m.getattr("_store")?;
    m.add("__doc__", descriptions::MODULE)?;
    m.add("_MODELS", mirror.getattr("records")?)?;
    for (name, method) in [
        ("_get_impl", "lookup_document"),
        ("_save_impl", "save_document"),
        ("_amend_impl", "amend_document"),
    ] {
        m.add(name, mirror.getattr(method)?)?;
    }
    let storage = m.getattr("storage")?;
    for name in [
        "_local_directory",
        "_remote_authority",
        "_normalize_remote_target",
        "_normalize_git_remote",
        "_target_identity",
        "_snap_to_scan_target",
        "_resolve_target",
    ] {
        m.add(name, storage.getattr(name)?)?;
    }
    m.add_function(wrap_pyfunction!(render, &m)?)?;
    m.add_function(wrap_pyfunction!(_caller_agent_name, &m)?)?;
    m.add_function(wrap_pyfunction!(_scan_targets, &m)?)?;
    expose(
        &m,
        "get_threat_model",
        &[("target", Field::Required)],
        descriptions::GET,
    )?;
    expose(
        &m,
        "save_threat_model",
        &[("target", Field::Required), ("content", Field::Required)],
        descriptions::SAVE,
    )?;
    expose(
        &m,
        "amend_threat_model",
        &[("target", Field::Required), ("addendum", Field::Required)],
        descriptions::AMEND,
    )?;
    publish(parent, &m)
}

#[test]
fn context_filters_non_text_entries_without_rewriting_labels() -> PyResult<()> {
    Python::attach(|py| {
        let ctx = py.import("types")?.call_method0("SimpleNamespace")?;
        let data = PyDict::new(py);
        data.set_item("scan_targets", ("  ", 42, " File ", "Doc"))?;
        ctx.setattr("context", &data)?;
        assert!(_scan_targets(&ctx)?.is_empty());
        let list = py
            .import("builtins")?
            .call_method1("list", (data.as_any().get_item("scan_targets")?,))?;
        data.set_item("scan_targets", list)?;
        assert_eq!(
            _scan_targets(&ctx)?.extract::<Vec<String>>()?,
            [" File ", "Doc"]
        );
        assert!(_caller_agent_name(&ctx)?.is_none());
        Ok(())
    })
}
