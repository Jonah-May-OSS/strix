//! Frozen argparse records shared by help, completion and rendering.
//! Use standard dataclasses so asdict, replace, pickle and type inspection
//! keep working for clients that import the records from cloud.spec.
use super::{
    api::*,
    records::{record, Default},
};
#[cfg(test)]
use pyo3::types::PyTuple;

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    use Default::*;
    let py = m.py();
    let options = kw!(py,"frozen"=>true,"module"=>"strix.interface.cloud.spec");
    let param = record(
        py,
        &options,
        "P",
        &[
            ("name", "str", Required),
            ("kind", "str", Kind),
            ("required", "bool", False),
            ("help", "str", Empty),
            ("flag", "str | None", Null),
        ],
    )?;
    param.setattr(
        "__doc__",
        "One command parameter. An explicit flag disambiguates common option names.",
    )?;
    m.add("P", param)?;
    m.add(
        "Cmd",
        record(
            py,
            &options,
            "Cmd",
            &[
                ("method", "str", Required),
                ("path", "str", Required),
                ("help", "str", Required),
                ("query", "tuple[P, ...]", Params),
                ("body", "tuple[P, ...]", Params),
                ("binary", "bool", False),
                ("wait_path", "str | None", Null),
                ("wait_self", "bool", False),
                ("link", "str | None", Null),
                ("idempotent", "bool", False),
            ],
        )?,
    )?;
    Ok(())
}

#[test]
fn immutable_records_preserve_defaults_and_field_order() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "schema_test")?;
        register(&m)?;
        let param = m.call_method1("P", ("amount",))?;
        let cmd = m.call_method1("Cmd", ("GET", "/example", "Help", (param.clone(),)))?;
        let dc = py.import("dataclasses")?;
        assert!(cmd
            .setattr("path", "/other")
            .unwrap_err()
            .is_instance(py, &dc.getattr("FrozenInstanceError")?));
        let values = dc.call_method1("asdict", (&cmd,))?;
        assert!(values
            .get_item("query")?
            .get_item(0)?
            .get_item("kind")?
            .eq("str")?);
        assert!(values.get_item("link")?.is_none());
        assert!(values.get_item("body")?.is_instance_of::<PyTuple>());
        assert!(!values.get_item("idempotent")?.is_truthy()?);
        Ok(())
    })
}
