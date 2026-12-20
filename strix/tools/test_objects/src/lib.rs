//! Public SDK surface for the approval inventory and its redacted CSV export.
#[path = "../../record_bindings.rs"]
mod bindings;
use bindings::*;
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};

const REMINDER: &str = r#"Note: this output shows HTTP 201 Created. If this test just created objects on the target, your next call must be register_test_object with every identifier returned, all in one call. Register identifiers only, never secrets, tokens or passwords. Ignore this if nothing was created or they are already registered."#;

#[pyfunction(pass_module, signature=(identifier,kind,source,agent_id=None,*,agent_name=None,details=None))]
fn register(
    m: &Module<'_>,
    identifier: &str,
    kind: &str,
    source: &str,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
    details: Option<&Obj<'_>>,
) -> PyResult<bool> {
    m.getattr("_store")?
        .call_method1(
            "record_object",
            (identifier, kind, source, agent_id, agent_name, details),
        )?
        .extract()
}

#[pyfunction(pass_module)]
fn seed_provisioned_accounts(m: &Module<'_>, instructions: Option<&str>) -> PyResult<usize> {
    let names = m.py().import("re")?.call_method1(
        "findall",
        (
            r"<username>\s*([^<\s][^<]*?)\s*</username>",
            instructions.unwrap_or_default(),
        ),
    )?;
    let mut count = 0;
    for name in names.try_iter()? {
        let name = name?.extract::<String>()?;
        if register(m, &name, "account", "provisioned", None, None, None)? {
            count += 1;
        }
    }
    Ok(count)
}

#[pyfunction(pass_module)]
fn with_registration_reminder<'p>(m: &Module<'p>, result: &Obj<'p>) -> PyResult<Obj<'p>> {
    if result.is_instance_of::<PyString>()
        && !m
            .getattr("_CREATED_RE")?
            .call_method1("search", (result,))?
            .is_none()
    {
        return result.call_method1("__add__", (format!("\n{REMINDER}"),));
    }
    Ok(result.clone())
}

#[pyfunction(pass_module,signature=(identifiers,kind,details,agent_id,agent_name))]
fn record_batch<'p>(
    m: &Module<'p>,
    identifiers: &Bound<'p, PyList>,
    kind: &str,
    details: &Obj<'p>,
    agent_id: Option<&str>,
    agent_name: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let added = PyList::empty(py);
    for value in identifiers.iter() {
        let id = value.extract::<String>()?;
        let attrs = if let Ok(map) = details.cast::<PyDict>() {
            match map.get_item(&value)? {
                Some(item) if item.is_truthy()? => Some(item),
                _ => map.get_item(value.call_method0("strip")?)?,
            }
        } else {
            None
        };
        if register(m, &id, kind, "agent", agent_id, agent_name, attrs.as_ref())? {
            added.append(value)?;
        }
    }
    let receipt = PyDict::new(py);
    receipt.set_item("success", !added.is_empty())?;
    receipt.set_item("registered", added)?;
    py.import("json")?.call_method1("dumps", (receipt,))
}

#[pyfunction(pass_module)]
fn dispatch<'p>(
    m: &Module<'p>,
    _name: &str,
    ctx: &Obj<'p>,
    fields: &Bound<'p, PyDict>,
) -> PyResult<Obj<'p>> {
    let author = m
        .getattr("storage")?
        .call_method1("record_author", (ctx,))?;
    let id = author.get_item(0)?;
    fields.set_item(
        "agent_name",
        if id.is_truthy()? {
            author.get_item(1)?
        } else {
            m.py().None().into_bound(m.py())
        },
    )?;
    fields.set_item("agent_id", id)?;
    m.py()
        .import("asyncio")?
        .call_method("to_thread", (m.getattr("record_batch")?,), Some(fields))
}

#[pymodule(gil_used = true)]
fn test_objects(parent: &Module<'_>) -> PyResult<()> {
    let m = setup(parent, "test_objects")?;
    let store = m.getattr("_store")?;
    m.add("_objects", store.getattr("records")?)?;
    m.add("_lock", store.getattr("lock")?)?;
    m.add(
        "matching_test_objects",
        store.getattr("matching_test_objects")?,
    )?;
    m.add(
        "_clean_details",
        m.py()
            .import("strix.report.writer")?
            .getattr("clean_object_details")?,
    )?;
    m.add(
        "_CREATED_RE",
        m.py()
            .import("re")?
            .call_method1("compile", (r"(?<![\w.,:/-])201(?![\w.,:/-])",))?,
    )?;
    m.add_function(wrap_pyfunction!(register, &m)?)?;
    m.add_function(wrap_pyfunction!(seed_provisioned_accounts, &m)?)?;
    m.add_function(wrap_pyfunction!(with_registration_reminder, &m)?)?;
    m.add_function(wrap_pyfunction!(record_batch, &m)?)?;
    expose_schema(
        &m,
        "register_test_object",
        &[
            ("identifiers", Field::Identifiers),
            ("kind", Field::Required),
            ("details", Field::Details),
        ],
        r##"Record objects you just created on the target as this test's own.

Call this right after a create succeeds (an account you registered, a
record, file, role, key or tenant you added), with the identifiers the
target returned. Later actions on registered objects are recognized as
work on test data. Register only what this test created; never an object
that existed before the test or belongs to someone else.

Args:
    identifiers: IDs, emails, usernames or names exactly as the target uses them.
        Identifiers only, never secrets, tokens or passwords. A bare word with no
        digit or "@" (a table, route or role name) is not accepted.
    kind: What they are, e.g. "account", "record", "file", "role".
    details: What the target returned about each object, keyed by its identifier, so
        the scan's record shows what was left behind. Pass every plain attribute you
        know, e.g. {"qa7f3@example.com": {"username": "qa7f3", "email":
        "qa7f3@example.com", "user_id": "Xk29dLq0", "role": "customer",
        "created_via": "POST /api/users"}}. Never passwords, tokens or keys."##,
        false,
    )?;
    publish(parent, &m)
}

#[test]
fn preserves_public_shape_and_does_not_disclose_details() -> PyResult<()> {
    Python::attach(|py| {
        let package = PyModule::new(py, "inventory_fixture")?;
        test_objects(&package)?;
        let m = package.getattr("tools")?.cast_into::<PyModule>()?;
        invoke_schema(
            &m,
            "register_test_object",
            r#"{"identifiers":["row-7","words"],"kind":"record","details":{"row-7":{"password":"hidden"}}}"#,
            false,
        )?;
        let rows = m.call_method1("matching_test_objects", ("words row-7",))?;
        assert_eq!(rows.len()?, 1);
        assert_eq!(rows.get_item(0)?.len()?, 3);
        assert!(!m.getattr("_objects")?.str()?.to_string().contains("hidden"));
        Ok(())
    })
}
