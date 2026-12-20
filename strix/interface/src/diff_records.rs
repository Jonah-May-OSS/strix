//! Git status records used for local change summaries and saved report metadata.
use crate::{
    api::*,
    schema::{record, Default::*},
};
use pyo3::types::PySlice;

const MODULE: &str = "strix.interface.utils";
pub(super) const FILES: [&str; 5] = [
    "added_files",
    "modified_files",
    "renamed_files",
    "deleted_files",
    "analyzable_files",
];

#[pyfunction]
fn to_metadata<'p>(scope: &Obj<'p>) -> PyResult<Map<'p>> {
    let data = PyDict::new(scope.py());
    for key in ["source_path", "workspace_subdir", "base_ref", "merge_base"]
        .into_iter()
        .chain(FILES)
    {
        data.set_item(key, scope.getattr(key)?)?;
    }
    for key in FILES {
        let files = data.as_any().get_item(key)?;
        data.set_item(format!("{key}_count"), files.len()?)?;
    }
    data.set_item("truncated_sections", scope.getattr("truncated_sections")?)?;
    Ok(data)
}

#[pyfunction(signature=(files,max_files=120))]
pub(super) fn _truncate_file_list<'p>(
    files: &Obj<'p>,
    max_files: isize,
) -> PyResult<(Obj<'p>, bool)> {
    if files.len()? as isize <= max_files {
        return Ok((files.clone(), false));
    }
    Ok((
        files.get_item(PySlice::new(files.py(), 0, max_files, 1))?,
        true,
    ))
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let options = kw!(py,"module"=>MODULE);
    m.add(
        "DiffEntry",
        record(
            py,
            &options,
            "DiffEntry",
            &[
                ("status", "str", Required),
                ("path", "str", Required),
                ("old_path", "str | None", Null),
                ("similarity", "int | None", Null),
            ],
        )?,
    )?;
    let scope = record(
        py,
        &options,
        "RepoDiffScope",
        &[
            ("source_path", "str", Required),
            ("workspace_subdir", "str | None", Required),
            ("base_ref", "str", Required),
            ("merge_base", "str", Required),
            ("added_files", "list[str]", Required),
            ("modified_files", "list[str]", Required),
            ("renamed_files", "list[dict[str, Any]]", Required),
            ("deleted_files", "list[str]", Required),
            ("analyzable_files", "list[str]", Required),
            ("truncated_sections", "dict[str, bool]", FreshDict),
        ],
    )?;
    scope.setattr(
        "to_metadata",
        py.import("functools")?
            .call_method1("partialmethod", (wrap_pyfunction!(to_metadata, m)?,))?,
    )?;
    m.add("RepoDiffScope", scope)?;
    m.add(
        "DiffScopeResult",
        record(
            py,
            &options,
            "DiffScopeResult",
            &[
                ("active", "bool", Required),
                ("mode", "str", Required),
                ("instruction_block", "str", Empty),
                ("metadata", "dict[str, Any]", FreshDict),
            ],
        )?,
    )?;
    m.add_function(wrap_pyfunction!(_truncate_file_list, m)?)
}

#[test]
fn counts_follow_live_fields_and_default_maps_are_private() -> PyResult<()> {
    Python::attach(|py| {
        let m = PyModule::new(py, "diff")?;
        register(&m)?;
        let files = PyList::new(py, ["a", "b"])?;
        let empty = PyList::empty(py);
        let scope = m.call_method1(
            "RepoDiffScope",
            (
                "src",
                py.None(),
                "base",
                "ref",
                &files,
                &empty,
                &empty,
                &empty,
                &files,
            ),
        )?;
        assert!(scope
            .call_method0("to_metadata")?
            .get_item("added_files_count")?
            .eq(2)?);
        files.append("c")?;
        assert!(scope
            .call_method0("to_metadata")?
            .get_item("analyzable_files_count")?
            .eq(3)?);
        let first = m.call_method1("DiffScopeResult", (true, "diff"))?;
        let other = m.call_method1("DiffScopeResult", (true, "diff"))?;
        assert!(!first.getattr("metadata")?.is(&other.getattr("metadata")?));
        assert!(!_truncate_file_list(&files, 3)?.1);
        let (part, truncated) = _truncate_file_list(&files, 2)?;
        assert!(truncated && part.len()? == 2 && files.len() == 3);
        Ok(())
    })
}
