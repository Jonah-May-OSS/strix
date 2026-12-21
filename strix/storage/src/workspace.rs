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

/// Preserve the caller's numeric identity only on Linux hosts that expose
/// both POSIX IDs. These keys must always be supplied as a pair.
#[pyfunction]
pub(super) fn host_identity_env(py: Python<'_>) -> PyResult<Dict<'_>> {
    let result = PyDict::new(py);
    if !py.import("sys")?.getattr("platform")?.eq("linux")? {
        return Ok(result);
    }
    let os = py.import("os")?;
    let builtin = py.import("builtins")?;
    let uid = builtin.call_method1("getattr", (&os, "getuid", py.None()))?;
    let gid = builtin.call_method1("getattr", (&os, "getgid", py.None()))?;
    if !uid.is_none() && !gid.is_none() {
        result.set_item("STRIX_HOST_UID", uid.call0()?.str()?)?;
        result.set_item("STRIX_HOST_GID", gid.call0()?.str()?)?;
    }
    Ok(result)
}

#[pyfunction]
pub(super) fn build_manifest_entries<'p>(local_sources: &Obj<'p>) -> PyResult<Dict<'p>> {
    let py = local_sources.py();
    let entries = PyDict::new(py);
    let local_dir = py.import("agents.sandbox.entries")?.getattr("LocalDir")?;
    visit_sources(local_sources, |_, name, path| {
        let options = PyDict::new(py);
        options.set_item("src", path)?;
        entries.set_item(name, local_dir.call((), Some(&options))?)
    })?;
    Ok(entries)
}

/// Validate every member before allocating the output buffer. Reserve the
/// archive path and reject collisions with earlier entries and source trees.
#[pyfunction(signature=(extra_files,local_sources=None))]
pub(super) fn build_extra_file_archive<'p>(
    extra_files: &Obj<'p>,
    local_sources: Option<&Obj<'p>>,
) -> PyResult<Option<Obj<'p>>> {
    let py = extra_files.py();
    let manager = py.import("strix.runtime.session_manager")?;
    let root = manager.getattr("_WORKSPACE_ROOT")?.extract::<String>()?;
    let logger = manager.getattr("logger")?;
    let taken = PyList::new(py, source_roots(local_sources)?)?;
    taken.append(manager.getattr("_EXTRA_FILE_ARCHIVE_REL")?)?;
    let mut members = Vec::new();
    for item in extra_files.try_iter()? {
        if let (Some(name), Some(data)) =
            validate_workspace_file(item?.cast()?, &taken, &root, &logger)?
        {
            taken.append(&name)?;
            members.push((name, data));
        }
    }
    if members.is_empty() {
        return Ok(None);
    }
    let tar = py.import("tarfile")?;
    let stream = py.import("io")?.getattr("BytesIO")?;
    let buffer = stream.call0()?;
    let mtime = py
        .get_type::<pyo3::types::PyInt>()
        .call1((py.import("time")?.call_method0("time")?,))?;
    let options = PyDict::new(py);
    options.set_item("fileobj", &buffer)?;
    options.set_item("mode", "w")?;
    options.set_item("format", tar.getattr("PAX_FORMAT")?)?;
    let archive = tar.call_method("open", (), Some(&options))?;
    let write = || -> PyResult<()> {
        for (name, data) in members {
            let info = tar.call_method1("TarInfo", (name,))?;
            info.setattr("size", data.len()?)?;
            info.setattr("mode", 0o644)?;
            info.setattr("mtime", &mtime)?;
            archive.call_method1("addfile", (info, stream.call1((data,))?))?;
        }
        Ok(())
    };
    let result = write();
    archive.call_method0("close")?;
    result?;
    Ok(Some(buffer.call_method0("getvalue")?))
}
