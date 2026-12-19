//! Validate workspace file metadata before any archive is written.
//! Paths are always POSIX paths, including for a Windows host.
use super::*;
use pyo3::types::{PyByteArray, PyBytes};

fn relative<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    let rel = path
        .strip_prefix(root)?
        .strip_prefix('/')?
        .trim_matches('/');
    if rel.split('/').any(|part| matches!(part, "" | "." | ".."))
        || rel.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(rel)
}

fn nested(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|tail| tail.starts_with('/'))
}

fn conflict(path: &str, root: &str) -> bool {
    !root.is_empty() && (root == path || nested(path, root) || nested(root, path))
}

#[pyfunction]
pub(super) fn source_roots(local_sources: Option<&Obj<'_>>) -> PyResult<Vec<String>> {
    let mut roots = Vec::new();
    if let Some(sources) = local_sources {
        for row in sources.try_iter()? {
            let row = row?;
            let subdir = row.call_method1("get", ("workspace_subdir",))?;
            if subdir.is_truthy()? && row.call_method1("get", ("source_path",))?.is_truthy()? {
                roots.push(
                    subdir
                        .str()?
                        .extract::<String>()?
                        .trim_matches('/')
                        .to_owned(),
                );
            }
        }
    }
    Ok(roots)
}

#[pyfunction]
pub(super) fn validate_workspace_file<'p>(
    entry: &Dict<'p>,
    taken: &Bound<'p, PyList>,
    root: &str,
    logger: &Obj<'p>,
) -> PyResult<(Option<String>, Option<Obj<'p>>)> {
    let py = entry.py();
    let path = entry.call_method1("get", ("workspace_path",))?;
    let text = if path.is_truthy()? {
        path.str()?.extract::<String>()?
    } else {
        String::new()
    };
    let content = entry.call_method1("get", ("content",))?;
    let data = if content.is_instance_of::<PyBytes>() || content.is_instance_of::<PyByteArray>() {
        Some(py.get_type::<PyBytes>().call1((content,))?)
    } else if content.is_instance_of::<PyString>() {
        Some(content.call_method1("encode", ("utf-8",))?)
    } else {
        None
    };
    let (Some(rel), Some(bytes)) = (relative(root, &text), data) else {
        logger.call_method1(
            "warning",
            (
                "Skipping invalid extra file entry (workspace_path=%r)",
                path,
            ),
        )?;
        return Ok((None, None));
    };
    for reserved in taken.iter() {
        if conflict(rel, &reserved.extract::<String>()?) {
            logger.call_method1(
                "warning",
                (
                    "Skipping extra file colliding with a local source tree or an \
                  earlier extra file (workspace_path=%r)",
                    path,
                ),
            )?;
            return Ok((None, None));
        }
    }
    Ok((Some(rel.to_owned()), Some(bytes)))
}

#[test]
fn workspace_boundaries_and_component_collisions() {
    for invalid in [
        "/workspaces/a",
        "/workspace/",
        "/workspace/../b",
        "/workspace/a/./b",
        "/workspace/a//b",
        "/workspace/b\n",
        "/workspace/b\u{7f}",
    ] {
        assert_eq!(relative("/workspace", invalid), None);
    }
    assert_eq!(
        relative("/workspace", "/workspace//café/data/"),
        Some("café/data")
    );
    for path in ["tree", "tree/code", "tree/code/data"] {
        assert!(conflict(path, "tree/code"));
    }
    assert!(!conflict("tree/codes", "tree/code"));
}
