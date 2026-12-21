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

// Saved workspace data is untrusted. Reapply the same local path checks as
// a fresh command, including private directories and destination traversal.
fn resume_error(name: &Obj<'_>, message: String, cause: Option<PyErr>) -> PyResult<PyErr> {
    let py = name.py();
    let error = PyErr::from_value(
        py.import("strix.interface.cli_args")?
            .call_method1("ResumeError", (format!("--resume {name}: {message}"),))?,
    );
    error.set_cause(py, cause);
    Ok(error)
}

#[pyfunction]
fn read_saved_run<'p>(name: &Obj<'p>, run_dir: &Obj<'p>) -> PyResult<Obj<'p>> {
    use pyo3::exceptions::{PyRuntimeError, PyTypeError};
    let py = name.py();
    let path = run_dir.call_method1("joinpath", ("run.json",))?;
    if !path.call_method0("exists")?.is_truthy()? {
        return Err(resume_error(
            name,
            format!("no such run (missing {path}; remove --resume for a fresh start)"),
            None,
        )?);
    }
    let writer = py.import("strix.report.writer")?;
    let state = match writer.call_method1("read_run_record", (run_dir,)) {
        Err(e) if e.is_instance_of::<PyRuntimeError>(py) || e.is_instance_of::<PyTypeError>(py) => {
            return Err(resume_error(
                name,
                format!("run.json unreadable: {}", e.value(py)),
                Some(e),
            )?)
        }
        result => result?,
    };
    let targets = get(&state, "targets_info")?;
    if targets.is_truthy()? {
        validate_local_paths(name, &targets)?;
    } else if !get(&state, "workspace_mount")?.is_truthy()?
        && !get(&state, "user_instruction")?.is_truthy()?
    {
        return Err(resume_error(
            name,
            "run.json has no targets_info".into(),
            None,
        )?);
    }
    Ok(state)
}

fn validate_local_paths(name: &Obj<'_>, targets: &Obj<'_>) -> PyResult<()> {
    let py = name.py();
    let path = py.import("pathlib")?.getattr("Path")?;
    for entry in targets.try_iter()? {
        let target = entry?;
        if !target.is_instance_of::<PyDict>() {
            continue;
        }
        let details = get(&target, "details")?;
        if !details.is_truthy()? {
            continue;
        }
        let kind = get(&target, "type")?;
        if kind.eq("local_code")? {
            let source = get(&details, "target_path")?;
            if source.is_truthy()? {
                let check = path
                    .call1((source,))?
                    .call_method0("expanduser")
                    .and_then(|dir| check_mountable_dir(&dir));
                if let Err(e) = check {
                    if !e.is_instance_of::<PyValueError>(py) {
                        return Err(e);
                    }
                    return Err(resume_error(name, text(e.value(py))?, Some(e))?);
                }
            }
        } else if kind.eq("repository")? {
            let cloned = get(&details, "cloned_repo_path")?;
            if cloned.is_truthy()?
                && !path
                    .call1((&cloned,))?
                    .call_method0("expanduser")?
                    .call_method0("exists")?
                    .is_truthy()?
            {
                return Err(resume_error(
                    name,
                    format!(
                        "cloned repo at {cloned} is missing. It was deleted between runs. \
                    Pick a fresh --run-name to re-clone, or restore the directory before resuming."
                    ),
                    None,
                )?);
            }
        }
    }
    Ok(())
}

#[pyfunction]
fn validate_saved_workspace(args: &Obj<'_>, state: &Obj<'_>) -> PyResult<()> {
    let py = args.py();
    let path = py.import("pathlib")?.getattr("Path")?;
    let name = args.getattr("resume")?;
    if !attr(args, "workspace_files")?.is_truthy()? {
        let saved = get(state, "workspace_files")?;
        let mut specs = Vec::new();
        if saved.is_truthy()? {
            for entry in saved.try_iter()? {
                let file = entry?;
                if !file.is_instance_of::<PyDict>() {
                    continue;
                }
                let source = path.call1((field(&file, "source_path")?,))?;
                if !source.call_method0("is_file")?.is_truthy()? {
                    continue;
                }
                let dest = field(&file, "workspace_path")?;
                if !dest.is_empty() {
                    specs.push(format!("{source}:{dest}"));
                }
            }
        }
        match resolve_workspace_files(py, Some(specs)) {
            Err(e) if e.is_instance_of::<PyValueError>(py) => {
                return Err(resume_error(
                    &name,
                    format!("invalid workspace file: {}", e.value(py)),
                    Some(e),
                )?)
            }
            result => args.setattr("workspace_files", result?)?,
        }
    }
    let mount = args.getattr("workspace_mount")?;
    if mount.is_truthy()?
        && !path
            .call1((&mount,))?
            .call_method0("expanduser")?
            .call_method0("is_dir")?
            .is_truthy()?
    {
        return Err(resume_error(&name,format!("the working directory {mount} is missing. Restore it before resuming, or start a fresh run."),None)?);
    }
    Ok(())
}

#[pyfunction]
fn require_snapshot(name: &Obj<'_>, directory: &Obj<'_>) -> PyResult<()> {
    let path = directory.call_method1("joinpath", ("agents.json",))?;
    if !path.call_method0("exists")?.is_truthy()? {
        return Err(resume_error(name,format!("missing {path}. The run was persisted but never reached its first agent snapshot — \
            there's nothing to resume from. Pick a fresh --run-name or remove --resume to start over with the same targets."),None)?);
    }
    Ok(())
}
pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    crate::document_files::register(m)?;
    export!(
        m,
        read_saved_run,
        validate_saved_workspace,
        require_snapshot,
        sanitize_name,
        derive_repo_base_name,
        derive_local_base_name,
        attach_workspace_mount,
        assign_workspace_subdirs,
        is_whitebox_scan,
        collect_local_sources,
        dedupe_local_targets,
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

// Build filesystem labels without converting surrogate-escaped host paths to
// UTF-8 first. Each disallowed code point maps to one dash.
#[pyfunction]
pub(super) fn sanitize_name(name: &Obj<'_>) -> PyResult<String> {
    let stripped = name.call_method0("strip")?;
    let mut label = String::new();
    for point in stripped.try_iter()? {
        let c = point?.extract::<char>().unwrap_or('-');
        label.push(
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            },
        );
    }
    if label.is_empty() {
        label.push_str("target");
    }
    Ok(label)
}

#[pyfunction]
fn derive_repo_base_name(repo_url: &Obj<'_>) -> PyResult<String> {
    let url = repo_url.call_method1("removesuffix", ("/",))?;
    let path = if url.contains(":")? && url.call_method1("startswith", ("git@",))?.is_truthy()? {
        url.call_method1("partition", (":",))?.get_item(2)?
    } else {
        let path = url
            .py()
            .import("urllib.parse")?
            .call_method1("urlparse", (&url,))?
            .getattr("path")?;
        if path.is_truthy()? {
            path
        } else {
            url
        }
    };
    let base = path
        .call_method1("rpartition", ("/",))?
        .get_item(2)?
        .call_method1("removesuffix", (".git",))?;
    if base.is_truthy()? {
        sanitize_name(&base)
    } else {
        Ok("repository".into())
    }
}

/// A working directory is a protected source, never a target. Copy the
/// collection first so a resumed run cannot modify the saved source list.
#[pyfunction]
fn attach_workspace_mount(args: &Obj<'_>) -> PyResult<()> {
    let mount = attr(args, "workspace_mount")?;
    if !mount.is_truthy()? {
        return Ok(());
    }
    let py = args.py();
    let name = derive_local_base_name(&mount)?;
    args.setattr("workspace_subdir", &name)?;
    let previous = attr(args, "local_sources")?;
    let sources = if previous.is_truthy()? {
        py.import("builtins")?.call_method1("list", (previous,))?
    } else {
        PyList::empty(py).into_any()
    };
    let entry = kw!(py,"source_path"=>mount,"workspace_subdir"=>name,"protect_metadata"=>true);
    sources.call_method1("append", (entry,))?;
    args.setattr("local_sources", sources)
}

#[test]
fn mount_is_separate_from_targets_and_saved_sources() -> PyResult<()> {
    Python::attach(|py| {
        let args = py.import("types")?.call_method0("SimpleNamespace")?;
        let saved = PyList::new(py, ["existing"])?;
        let targets = PyList::empty(py);
        args.setattr("targets_info", &targets)?;
        args.setattr("local_sources", &saved)?;
        attach_workspace_mount(&args)?;
        assert!(args.getattr("local_sources")?.is(&saved));
        args.setattr("workspace_mount", "docs")?;
        attach_workspace_mount(&args)?;
        let current = args.getattr("local_sources")?;
        assert_eq!(current.len()?, 2);
        assert_eq!(saved.len(), 1);
        assert!(current
            .get_item(1)?
            .get_item("protect_metadata")?
            .is_truthy()?);
        assert!(current
            .get_item(1)?
            .get_item("workspace_subdir")?
            .eq("docs")?);
        assert!(args.getattr("targets_info")?.is(&targets) && targets.is_empty());
        Ok(())
    })
}

#[pyfunction]
fn derive_local_base_name(path_str: &Obj<'_>) -> PyResult<String> {
    let py = path_str.py();
    let path = py.import("pathlib")?.call_method1("Path", (path_str,))?;
    let resolved = match path.call_method0("resolve") {
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py) =>
        {
            path
        }
        other => other?,
    };
    let name = resolved.getattr("name")?;
    if name.is_truthy()? {
        sanitize_name(&name)
    } else {
        Ok("workspace".into())
    }
}

#[pyfunction]
fn assign_workspace_subdirs(targets_info: &Obj<'_>) -> PyResult<()> {
    let mut counts = HashMap::<String, usize>::new();
    for item in targets_info.try_iter()? {
        let item = item?;
        let details = item.get_item("details")?;
        let kind = item.get_item("type")?;
        let name = if kind.eq("repository")? {
            derive_repo_base_name(&details.get_item("target_repo")?)?
        } else if kind.eq("local_code")? {
            derive_local_base_name(&details.call_method1("get", ("target_path", "local"))?)?
        } else {
            continue;
        };
        let count = counts.entry(name.clone()).or_default();
        *count += 1;
        let label = if *count == 1 {
            name
        } else {
            format!("{name}-{count}")
        };
        details.set_item("workspace_subdir", label)?;
    }
    Ok(())
}

#[pyfunction]
fn is_whitebox_scan(targets_info: &Obj<'_>) -> PyResult<bool> {
    if !targets_info.is_truthy()? {
        return Ok(false);
    }
    for item in targets_info.try_iter()? {
        if get(&item?, "type")?.eq("local_code")? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[pyfunction]
fn collect_local_sources<'p>(targets_info: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = targets_info.py();
    let result = PyList::empty(py);
    for item in targets_info.try_iter()? {
        let item = item?;
        let details = item.get_item("details")?;
        let kind = item.get_item("type")?;
        let local = kind.eq("local_code")?;
        let field = if local {
            "target_path"
        } else if kind.eq("repository")? {
            "cloned_repo_path"
        } else {
            continue;
        };
        if !details.contains(field)? {
            continue;
        }
        let row = kw!(py,"source_path"=>details.get_item(field)?,"workspace_subdir"=>get(&details,"workspace_subdir")?,"protect_metadata"=>local);
        if local {
            row.set_item("read_only", get(&details, "read_only")?.is_truthy()?)?;
        }
        result.append(row)?;
    }
    Ok(result)
}

#[pyfunction]
fn dedupe_local_targets<'p>(targets_info: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let seen = pyo3::types::PySet::empty(targets_info.py())?;
    let result = PyList::empty(targets_info.py());
    for item in targets_info.try_iter()? {
        let item = item?;
        let details = get(&item, "details")?;
        if get(&item, "type")?.eq("local_code")? && details.is_truthy()? {
            let path = get(&details, "target_path")?;
            if path.is_truthy()? {
                if seen.contains(&path)? {
                    continue;
                }
                seen.add(path)?;
            }
        }
        result.append(item)?;
    }
    Ok(result)
}

#[test]
fn labels_do_not_leak_parent_paths_or_repository_suffixes() -> PyResult<()> {
    Python::attach(|py| {
        for (source, label) in [
            ("git@example:private/name.git", "name"),
            ("https://example/a/b.git/", "b"),
            ("repo.git.git", "repo.git"),
            ("proj é.git", "proj--"),
        ] {
            assert_eq!(derive_repo_base_name(&PyString::new(py, source))?, label);
        }
        Ok(())
    })
}

#[test]
fn saved_files_are_revalidated_and_explicit_files_win() -> PyResult<()> {
    Python::attach(|py| {
        let tmp = py.import("tempfile")?.call_method0("TemporaryDirectory")?;
        let folder = py
            .import("pathlib")?
            .call_method1("Path", (tmp.getattr("name")?,))?;
        let source = folder.call_method1("joinpath", ("example.txt",))?;
        source.call_method1("write_text", ("example",))?;
        let args = py.import("types")?.call_method0("SimpleNamespace")?;
        args.setattr("resume", "sample")?;
        args.setattr("workspace_mount", py.None())?;
        let file = kw!(py,"source_path"=>&source,"workspace_path"=>"/workspace/example.txt");
        let state = kw!(py,"workspace_files"=>PyList::new(py,[&file])?);
        validate_saved_workspace(&args, &state)?;
        let files = args.getattr("workspace_files")?;
        assert_eq!(files.len()?, 1);
        file.set_item("workspace_path", "../private")?;
        validate_saved_workspace(&args, &state)?;
        assert!(files.is(&args.getattr("workspace_files")?));
        args.setattr("workspace_files", py.None())?;
        let err = validate_saved_workspace(&args, &state).unwrap_err();
        assert!(err.is_instance_of::<PyValueError>(py));
        assert!(err.value(py).str()?.contains("invalid workspace file")?);
        source.call_method0("unlink")?;
        validate_saved_workspace(&args, &state)?;
        assert!(args.getattr("workspace_files")?.is_empty()?);
        tmp.call_method0("cleanup")?;
        Ok(())
    })
}
