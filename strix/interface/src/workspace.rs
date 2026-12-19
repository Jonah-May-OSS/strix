//! Host-side directory and workspace file checks. Keep pathlib's drive,
//! symlink, home expansion and case-folding semantics on the current OS.
use crate::api::*;
use std::collections::HashMap;

const SYSTEM_TREES: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/lib",
    "/lib64",
    "/nix/store",
    "/run/current-system/sw",
    "/Applications",
    "/Library",
    "/System",
    "/dev",
    "/boot",
    "/proc",
    "/sys",
];
const SYSTEM_ROOTS: &[&str] = &[
    "/", "/private", "/var", "/opt", "/home", "/root", "/srv", "/Users", "/Volumes",
];
const WINDOWS_TREES: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
];
const PRIVATE_NAMES: &[&str] = &[
    ".ssh",
    ".tsh",
    ".brev",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config",
    ".npm",
    ".pki",
    ".terraform.d",
];

fn parts(path: &Obj<'_>) -> PyResult<Vec<String>> {
    path.getattr("parts")?
        .try_iter()?
        .map(|part| part?.call_method0("casefold")?.extract())
        .collect()
}

#[pyfunction]
fn _is_within(path: &Obj<'_>, ancestor: &Obj<'_>) -> PyResult<bool> {
    Ok(parts(path)?.starts_with(&parts(ancestor)?))
}

fn protected(path: &Obj<'_>, class: &Obj<'_>) -> PyResult<bool> {
    if path.eq(path.getattr("parent")?)? {
        return Ok(true);
    }
    let name = path.str()?.call_method0("casefold")?;
    let exact = |item: &Obj<'_>| name.eq(item.str()?.call_method0("casefold")?);
    if exact(&class.call_method0("home")?.call_method0("resolve")?)? {
        return Ok(true);
    }
    for root in SYSTEM_ROOTS {
        let root = class.call1((*root,))?;
        if exact(&root)? || exact(&root.call_method0("resolve")?)? {
            return Ok(true);
        }
    }
    let path_parts = parts(path)?;
    let within = |root: &Obj<'_>| -> PyResult<bool> {
        Ok(path_parts.starts_with(&parts(root)?)
            || path_parts.starts_with(&parts(&root.call_method0("resolve")?)?))
    };
    if path.py().import("os")?.getattr("name")?.eq("nt")? {
        let drive = class.call1((path.getattr("anchor")?,))?;
        if exact(&drive.call_method1("joinpath", ("Users",))?)? {
            return Ok(true);
        }
        for tree in WINDOWS_TREES {
            if within(&drive.call_method1("joinpath", (*tree,))?)? {
                return Ok(true);
            }
        }
    }
    for tree in SYSTEM_TREES {
        if within(&class.call1((*tree,))?)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn check_mountable_dir(path: &Obj<'_>) -> PyResult<()> {
    let class = path.py().import("pathlib")?.getattr("Path")?;
    let resolved = path.call_method0("resolve")?;
    if !resolved.call_method0("is_dir")?.is_truthy()? {
        return Err(PyValueError::new_err(format!(
            "'{path}' is not an existing directory."
        )));
    }
    if protected(&resolved, &class)? {
        return Err(PyValueError::new_err(format!(
            "Refusing to mount '{resolved}' into the sandbox: it is a system or home directory, \
             not a codebase. Point the target at the project directory you want tested."
        )));
    }
    for part in resolved.getattr("parts")?.try_iter()? {
        let part = part?;
        let lower: String = part.call_method0("casefold")?.extract()?;
        if PRIVATE_NAMES.contains(&lower.as_str()) {
            return Err(PyValueError::new_err(format!(
                "Refusing to mount '{resolved}' into the sandbox: '{part}' holds credentials, not code.")));
        }
    }
    Ok(())
}

// On Windows, the colon in a drive letter is part of the source path.
fn split_spec(spec: &str, windows: bool) -> (&str, Option<&str>) {
    if let Some((source, dest)) = spec.rsplit_once(':') {
        let drive = windows
            && source.trim().len() == 1
            && source.trim().as_bytes()[0].is_ascii_alphabetic();
        if !drive && !dest.trim().is_empty() {
            return (source.trim(), Some(dest.trim()));
        }
    }
    (spec.trim(), None)
}

fn destination(spec: &str, raw: &str, absolute: bool) -> PyResult<String> {
    let candidate = if raw.starts_with('/') || absolute {
        raw.strip_prefix("/workspace/").ok_or_else(|| {
            PyValueError::new_err(format!(
                "'{spec}' must land inside the workspace: use a relative destination \
                 or a path under /workspace"
            ))
        })?
    } else {
        raw
    };
    let candidate = candidate.trim_matches('/');
    if candidate.is_empty() {
        return Err(PyValueError::new_err(format!(
            "'{spec}' has an empty destination path"
        )));
    }
    if candidate
        .split('/')
        .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(PyValueError::new_err(format!(
            "'{spec}' has an invalid destination path: {candidate}"
        )));
    }
    if candidate.bytes().any(|c| c.is_ascii_control()) {
        return Err(PyValueError::new_err(format!(
            "'{spec}' has a control character in its destination path"
        )));
    }
    Ok(candidate.to_owned())
}

#[pyfunction]
fn _workspace_file_dest(spec: &str, source: &Obj<'_>) -> PyResult<String> {
    let name = text(&source.getattr("name")?)?;
    let raw = split_spec(spec, cfg!(windows)).1.unwrap_or(&name);
    let path = source
        .py()
        .import("pathlib")?
        .call_method1("Path", (raw,))?;
    destination(spec, raw, path.call_method0("is_absolute")?.is_truthy()?)
}

#[pyfunction(signature=(specs))]
fn resolve_workspace_files<'p>(
    py: Python<'p>,
    specs: Option<Vec<String>>,
) -> PyResult<Bound<'p, PyList>> {
    let class = py.import("pathlib")?.getattr("Path")?;
    let result = PyList::empty(py);
    let mut seen = HashMap::new();
    for spec in specs.unwrap_or_default() {
        let (raw, _) = split_spec(&spec, cfg!(windows));
        let source = class.call1((raw,))?.call_method0("expanduser")?;
        if !source.call_method0("is_file")?.is_truthy()? {
            return Err(PyValueError::new_err(format!(
                "'{source}' is not an existing file"
            )));
        }
        if let Err(e) = source
            .call_method1("open", ("rb",))
            .and_then(|file| file.call_method0("close"))
        {
            if !e.is_instance_of::<PyOSError>(py) {
                return Err(e);
            }
            let err = PyValueError::new_err(format!("Cannot read '{source}': {}", e.value(py)));
            err.set_cause(py, Some(e));
            return Err(err);
        }
        let dest = _workspace_file_dest(&spec, &source)?;
        if let Some(first) = seen.insert(dest.clone(), text(&source)?) {
            return Err(PyValueError::new_err(format!(
                "Two workspace files target /workspace/{dest}: '{first}' and '{source}'"
            )));
        }
        let entry = PyDict::new(py);
        entry.set_item("source_path", source.call_method0("resolve")?.str()?)?;
        entry.set_item("workspace_path", format!("/workspace/{dest}"))?;
        result.append(entry)?;
    }
    Ok(result)
}

#[pyfunction(signature=(workspace_files))]
fn read_workspace_files<'p>(
    py: Python<'p>,
    workspace_files: Option<&Obj<'p>>,
) -> PyResult<Bound<'p, PyList>> {
    let result = PyList::empty(py);
    if let Some(files) = workspace_files {
        let class = py.import("pathlib")?.getattr("Path")?;
        for file in files.try_iter()? {
            let file = file?;
            let path = class.call1((file.get_item("source_path")?,))?;
            let entry = PyDict::new(py);
            entry.set_item("workspace_path", file.get_item("workspace_path")?)?;
            entry.set_item("content", path.call_method0("read_bytes")?)?;
            result.append(entry)?;
        }
    }
    Ok(result)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        check_mountable_dir,
        _is_within,
        _workspace_file_dest,
        resolve_workspace_files,
        read_workspace_files
    )
}

#[test]
fn windows_drive_does_not_supply_a_destination() {
    assert_eq!(split_spec(r"C:\notes.txt", true), (r"C:\notes.txt", None));
    assert_eq!(
        split_spec(r"C:\notes.txt:notes/doc", true),
        (r"C:\notes.txt", Some("notes/doc"))
    );
    assert_eq!(split_spec("x:doc", false), ("x", Some("doc")));
}

#[test]
fn destinations_must_be_single_line_and_stay_in_workspace() {
    Python::attach(|_| {
        for path in [
            "../file",
            "a/../b",
            "a//b",
            "./b",
            "/etc/test",
            "/workspace/",
            "a\nb",
            "a\u{7f}b",
        ] {
            assert!(destination("file", path, false).is_err());
        }
        assert_eq!(
            destination("file", "/workspace/docs/a", true).unwrap(),
            "docs/a"
        );
    });
}
