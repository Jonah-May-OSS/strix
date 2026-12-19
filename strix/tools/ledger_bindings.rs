//! Per-run ledgers use an author captured on the event loop and a locked
//! worker-thread transaction. Resolve uuid4 on each allocation attempt batch.
use super::bindings::*;
use pyo3::{prelude::*, types::PyDict};

#[pyfunction(pass_module)]
fn allocate<'p>(m: &Module<'p>) -> PyResult<Obj<'p>> {
    m.getattr("storage")?.call_method1(
        "unused_record_id",
        (
            m.getattr("_store")?.getattr("records")?,
            m.getattr("uuid")?.getattr("uuid4")?,
            m.getattr(
                m.getattr("_attempts_key")?
                    .cast::<pyo3::types::PyString>()?,
            )?,
        ),
    )
}

pub fn initialize(m: &Module<'_>, kind: &str, create: &str, alias: &str) -> PyResult<()> {
    let key = format!("_{}_ID_GENERATION_ATTEMPTS", kind.to_uppercase());
    m.add(key.as_str(), 1024)?;
    m.add("_attempts_key", key)?;
    let generator = wrap_pyfunction!(allocate, m)?;
    m.add(format!("_generate_{kind}_id").as_str(), &generator)?;
    m.add(
        "_caller_identity",
        m.getattr("storage")?.getattr("record_author")?,
    )?;
    m.add(
        alias,
        m.py().import("functools")?.call_method1(
            "partial",
            (m.getattr("_store")?.getattr(create)?, generator),
        )?,
    )
}

pub enum Author {
    Writer,
    Reader,
}

pub fn render<'p>(
    m: &Module<'p>,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
    operation: &str,
    author: Option<Author>,
) -> PyResult<Obj<'p>> {
    if let Some(author) = author {
        let identity = m.call_method1("_caller_identity", (ctx,))?;
        if matches!(author, Author::Writer) {
            fields.set_item("agent_id", identity.get_item(0)?)?;
            fields.set_item("agent_name", identity.get_item(1)?)?;
        } else {
            fields.set_item("caller_agent_id", identity.get_item(0)?)?;
        }
    }
    m.py().import("asyncio")?.call_method(
        "to_thread",
        (
            m.getattr("storage")?.getattr("render_record")?,
            m.getattr(operation)?,
        ),
        Some(fields),
    )
}
