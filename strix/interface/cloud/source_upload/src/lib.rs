//! Local review and deterministic ZIP packaging. This module has no transport.
#[macro_use]
#[path = "../../../shared/api.rs"]
mod api;
use api::*;
use pyo3::types::PyTuple;
mod archive;
mod selection;

fn policy(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.cloud_policy")
}

fn failed(py: Python<'_>, message: &str, e: PyErr) -> PyResult<PyErr> {
    if !e.is_instance_of::<PyOSError>(py) {
        return Ok(e);
    }
    let error = cloud_error(py, &format!("{message}: {}", e.value(py)))?;
    error.set_cause(py, Some(e));
    Ok(error)
}

#[pyfunction]
fn total_bytes(manifest: &Obj<'_>) -> PyResult<u64> {
    manifest
        .getattr("files")?
        .try_iter()?
        .try_fold(0, |sum, item| {
            Ok(sum + item?.getattr("size")?.extract::<u64>()?)
        })
}

#[pyfunction(signature=(manifest,*,show_files,archive_bytes=None,archive_sha256=None))]
fn as_dict<'p>(
    manifest: &Obj<'p>,
    show_files: bool,
    archive_bytes: Option<u64>,
    archive_sha256: Option<&str>,
) -> PyResult<Obj<'p>> {
    let py = manifest.py();
    let args = kw!(py,"show_files"=>show_files,"archive_bytes"=>archive_bytes,"archive_sha256"=>archive_sha256);
    policy(py)?.call_method("_manifest_summary", (manifest,), Some(&args))
}

#[pyfunction(signature=(bundle,*,show_files))]
fn summary<'p>(bundle: &Obj<'p>, show_files: bool) -> PyResult<Obj<'p>> {
    let opts = kw!(bundle.py(),"show_files"=>show_files,"archive_bytes"=>bundle.getattr("archive_bytes")?,"archive_sha256"=>bundle.getattr("archive_sha256")?);
    bundle
        .getattr("manifest")?
        .call_method("as_dict", (), Some(&opts))
}

fn records(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    let dataclasses = py.import("dataclasses")?;
    let partial = py.import("functools")?.getattr("partialmethod")?;
    let manifest = kw!(py,
        "total_bytes"=>py.import("builtins")?.call_method1("property",(wrap_pyfunction!(total_bytes,m)?,))?,
        "as_dict"=>partial.call1((wrap_pyfunction!(as_dict,m)?,))?
    );
    let bundle = kw!(py,"summary"=>partial.call1((wrap_pyfunction!(summary,m)?,))?);
    for (name, fields, namespace) in [
        (
            "SelectedFile",
            vec![
                ("path", "Path"),
                ("archive_name", "str"),
                ("size", "int"),
                ("device", "int"),
                ("inode", "int"),
                ("mtime_ns", "int"),
                ("ctime_ns", "int"),
            ],
            PyDict::new(py),
        ),
        (
            "SourceManifest",
            vec![
                ("source", "Path"),
                ("files", "tuple[SelectedFile, ...]"),
                ("excluded", "Counter[str]"),
                ("include_hidden", "bool"),
                ("include_sensitive", "bool"),
                ("include_archives", "bool"),
            ],
            manifest,
        ),
        (
            "SourceBundle",
            vec![
                ("manifest", "SourceManifest"),
                ("archive_path", "Path"),
                ("archive_bytes", "int"),
                ("archive_sha256", "str"),
            ],
            bundle,
        ),
    ] {
        // This extension is initialized before its name is in sys.modules.
        // Use concrete types so dataclasses never needs to resolve forward refs.
        let builtins = py.import("builtins")?;
        let fields = fields
            .into_iter()
            .map(|(field, kind)| -> PyResult<_> {
                let typ = match kind {
                    "Path" | "SourceManifest" => m.getattr(kind)?,
                    "Counter[str]" => m.getattr("Counter")?.get_item(builtins.getattr("str")?)?,
                    "tuple[SelectedFile, ...]" => builtins
                        .getattr("tuple")?
                        .get_item((m.getattr("SelectedFile")?, py.Ellipsis()))?,
                    _ => builtins.getattr(kind)?,
                };
                Ok((field, typ))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let opts = kw!(py,"module"=>m.name()?,"frozen"=>true,"namespace"=>namespace);
        m.add(
            name,
            dataclasses.call_method("make_dataclass", (name, fields), Some(&opts))?,
        )?;
    }
    Ok(())
}

#[pymodule(gil_used = true)]
fn source_upload(m: &Module<'_>) -> PyResult<()> {
    let py = m.py();
    m.add("Path", py.import("pathlib")?.getattr("Path")?)?;
    m.add("Counter", py.import("collections")?.getattr("Counter")?)?;
    m.add("http", http(py)?)?;
    for (name, value) in [
        ("MAX_FILES", 20_000),
        ("MAX_FILE_BYTES", 25 * 1024 * 1024),
        ("MAX_TOTAL_BYTES", 250 * 1024 * 1024),
        ("MAX_ARCHIVE_BYTES", 50 * 1024 * 1024),
        ("MAX_CANDIDATE_PATHS", 200_000),
        ("MAX_IGNORE_BYTES", 64 * 1024),
        ("MAX_IGNORE_PATTERNS", 1_000),
        ("MAX_IGNORE_PATTERN_CHARS", 1024),
        ("_LARGEST_FILES_SHOWN", 5),
    ] {
        m.add(name, value)?;
    }
    let rules = policy(py)?;
    for name in [
        "_has_archive_magic",
        "_exclusion_reason",
        "_pruned_directory_reason",
        "_git_relative_path",
        "_check_candidate_limit",
        "_validate_patterns",
        "_read_ignore_file",
        "_load_ignore_patterns",
        "_archive_too_large_error",
        "_selection_stat",
        "_check_file_identity",
    ] {
        m.add(name, rules.getattr(name)?)?;
    }
    records(m)?;
    selection::register(m)?;
    archive::register(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewed_archives_are_stable_and_cleaned_up() -> PyResult<()> {
        let root = tempfile::tempdir()?;
        std::fs::write(root.path().join("z.md"), "text")?;
        std::fs::write(root.path().join("a.txt"), "more")?;
        std::fs::write(root.path().join("secrets.txt"), "omit")?;
        Python::attach(|py| {
            let m = py.import("strix.interface.cloud.source_upload")?;
            let opts = kw!(py,"include_hidden"=>false,"include_sensitive"=>false,"include_archives"=>false,"exclude"=>PyList::empty(py));
            let mut receipts = Vec::new();
            for _ in 0..2 {
                let bundle = m.call_method("prepare_source", (root.path(),), Some(&opts))?;
                let path = bundle
                    .getattr("archive_path")?
                    .extract::<std::path::PathBuf>()?;
                let body = std::fs::read(&path)?;
                m.call_method1("remove_bundle", (&bundle,))?;
                assert!(!path.exists());
                let report =
                    bundle.call_method("summary", (), Some(&kw!(py,"show_files"=>true)))?;
                assert_eq!(
                    report.get_item("files")?.extract::<Vec<String>>()?,
                    vec!["a.txt", "z.md"]
                );
                assert!(report.get_item("archive_bytes")?.eq(body.len())?);
                let expected = py
                    .import("hashlib")?
                    .call_method1("sha256", (PyBytes::new(py, &body),))?
                    .call_method0("hexdigest")?;
                assert!(report.get_item("archive_sha256")?.eq(expected)?);
                receipts.push(body);
            }
            assert_eq!(receipts[0], receipts[1]);
            Ok(())
        })
    }

    #[test]
    fn zip_writer_rejects_a_file_replaced_after_review() -> PyResult<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("reviewed.txt");
        std::fs::write(&path, "original")?;
        Python::attach(|py| {
            let m = py.import("strix.interface.cloud.source_upload")?;
            let folder = m.call_method1("Path", (root.path(),))?;
            let manifest = m.call_method1("select_source", (folder,))?;
            std::fs::rename(&path, root.path().join("previous"))?;
            std::fs::write(&path, "replaced")?;
            let err = m
                .call_method1(
                    "_write_archive",
                    (root.path().join("out.zip"), manifest.getattr("files")?),
                )
                .unwrap_err();
            assert!(err.is_instance(py, &http(py)?.getattr("CloudError")?));
            assert!(err.to_string().contains("changed while"));
            Ok(())
        })
    }
}
