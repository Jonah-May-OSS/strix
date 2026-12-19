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

// Resolve host paths with pathlib so link resolution, drive letters and
// case sensitivity follow the host, independently of the POSIX target.
fn visit_sources<'p>(
    sources: &Obj<'p>,
    mut visit: impl FnMut(Obj<'p>, Obj<'p>, Obj<'p>) -> PyResult<()>,
) -> PyResult<()> {
    let path = sources.py().import("pathlib")?.getattr("Path")?;
    for row in sources.try_iter()? {
        let row = row?;
        let name = row.call_method1("get", ("workspace_subdir",))?;
        let src = row.call_method1("get", ("source_path",))?;
        if name.is_truthy()? && src.is_truthy()? {
            let resolved = path
                .call1((src,))?
                .call_method0("expanduser")?
                .call_method0("resolve")?;
            visit(row, name, resolved)?;
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn source_directories<'p>(local_sources: &Obj<'p>) -> PyResult<Vec<(Obj<'p>, Obj<'p>)>> {
    let mut dirs = Vec::new();
    visit_sources(local_sources, |_, name, path| {
        dirs.push((name, path));
        Ok(())
    })?;
    Ok(dirs)
}

fn pointer<'p>(file: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let opts = PyDict::new(file.py());
    opts.set_item("encoding", "utf-8")?;
    opts.set_item("errors", "replace")?;
    let content = match file.call_method("read_text", (), Some(&opts)) {
        Err(err) if err.is_instance_of::<pyo3::exceptions::PyOSError>(file.py()) => {
            return Ok(None)
        }
        result => result?,
    };
    for line in content.call_method0("splitlines")?.try_iter()? {
        let line = line?.extract::<String>()?;
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim() == "gitdir" && !value.trim().is_empty() {
            let candidate = file
                .py()
                .import("pathlib")?
                .call_method1("Path", (value.trim(),))?
                .call_method0("expanduser")?;
            let resolved = file
                .getattr("parent")?
                .call_method1("joinpath", (candidate,))?
                .call_method0("resolve")?;
            return Ok(Some(resolved));
        }
    }
    Ok(None)
}

fn mount<'p>(source: &Obj<'p>, target: &str, read_only: bool) -> PyResult<Dict<'p>> {
    let item = PyDict::new(source.py());
    item.set_item("source", source.str()?)?;
    item.set_item("target", target)?;
    item.set_item("read_only", read_only)?;
    Ok(item)
}

fn protect_metadata<'p>(tree: &Obj<'p>, target: &str, mounts: &mut Vec<Dict<'p>>) -> PyResult<()> {
    let inside = |path: &Obj<'p>| path.call_method1("is_relative_to", (tree,))?.is_truthy();
    for name in [".git", ".agents", ".codex"] {
        let entry = tree.call_method1("joinpath", (name,))?;
        let file = entry.call_method0("is_file")?.is_truthy()?;
        if (!file && !entry.call_method0("is_dir")?.is_truthy()?)
            || !inside(&entry.call_method0("resolve")?)?
        {
            continue;
        }
        mounts.push(mount(&entry, &format!("{target}/{name}"), true)?);
        if !file {
            continue;
        }
        let Some(dir) = pointer(&entry)? else {
            continue;
        };
        if dir.call_method0("exists")?.is_truthy()? && inside(&dir)? {
            let relative = dir
                .call_method1("relative_to", (tree,))?
                .call_method0("as_posix")?;
            mounts.push(mount(&dir, &format!("{target}/{relative}"), true)?);
        }
    }
    Ok(())
}

#[pyfunction]
pub(super) fn source_mounts<'p>(local_sources: &Obj<'p>, root: &str) -> PyResult<Vec<Dict<'p>>> {
    let mut mounts = Vec::new();
    visit_sources(local_sources, |row, name, tree| {
        let target = format!("{root}/{name}");
        let read_only = row.call_method1("get", ("read_only",))?.is_truthy()?;
        mounts.push(mount(&tree, &target, read_only)?);
        if !read_only
            && row
                .call_method1("get", ("protect_metadata",))?
                .is_truthy()?
        {
            protect_metadata(&tree, &target, &mut mounts)?;
        }
        Ok(())
    })?;
    Ok(mounts)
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
