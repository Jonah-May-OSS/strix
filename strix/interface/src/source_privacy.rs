//! Local privacy rules for the manifest preview. Do not read file contents
//! before applying path exclusions. Keep glob semantics consistent with pathlib.
use crate::api::*;
use pyo3::types::PyTuple;

const EXCLUDED: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".tox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "coverage",
    "target",
    ".next",
    ".nuxt",
    ".gradle",
];
const PRIVATE_FILES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "service_account.json",
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "application_default_credentials.json",
];
const PRIVATE_SUFFIXES: &[&str] = &[".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"];
const PRIVATE_PREFIXES: &[&str] = &["secrets.", "secret.", ".env."];
const PRIVATE_PATHS: &[&[&str]] = &[
    &[".aws", "credentials"],
    &[".aws", "config"],
    &[".docker", "config.json"],
    &[".config", "gcloud", "credentials.db"],
    &[".azure", "accesstokens.json"],
    &[".azure", "azureprofile.json"],
    &[".kube", "config"],
];
const ARCHIVES: &[&str] = &[
    ".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz", ".7z", ".rar", ".gz", ".bz2", ".xz",
    ".jar", ".war", ".whl", ".nupkg", ".apk", ".ipa",
];
const MAGIC: &[&[u8]] = &[
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
];

fn source_module(py: Python<'_>) -> PyResult<Module<'_>> {
    py.import("strix.interface.cloud.source_upload")
}

fn sensitive(parts: &[String]) -> bool {
    let Some(name) = parts.last() else {
        return false;
    };
    PRIVATE_FILES.contains(&name.as_str())
        || PRIVATE_SUFFIXES.iter().any(|s| name.ends_with(s))
        || PRIVATE_PREFIXES.iter().any(|s| name.starts_with(s))
        || PRIVATE_PATHS.iter().any(|suffix| {
            parts.len() >= suffix.len() && parts[parts.len() - suffix.len()..] == **suffix
        })
}

#[pyfunction]
fn _archive_name(name: &Bound<'_, PyString>) -> bool {
    let lower = name.to_string_lossy().to_lowercase();
    ARCHIVES.iter().any(|s| lower.ends_with(s))
}

fn _archive_header(header: &[u8]) -> bool {
    MAGIC.iter().any(|prefix| header.starts_with(prefix)) || header.get(257..262) == Some(b"ustar")
}

// PurePosixPath.match checks path components, while fnmatch applies to the
// whole relative name using platform case rules. Preserve both behaviors.
fn user_patterns(relative: &Obj<'_>, patterns: &Bound<'_, PyList>) -> PyResult<bool> {
    if patterns.is_empty() {
        return Ok(false);
    }
    let py = relative.py();
    let raw = relative.call_method0("as_posix")?;
    let path = py
        .import("pathlib")?
        .call_method1("PurePosixPath", (&raw,))?;
    let glob = py.import("fnmatch")?.getattr("fnmatch")?;
    for pattern in patterns.iter() {
        let recursive = pattern.call_method1("endswith", ("/",))?.is_truthy()?;
        let rule = if recursive {
            let trimmed = pattern.call_method1("rstrip", ("/",))?;
            if !trimmed.is_truthy()? {
                continue;
            }
            trimmed
        } else {
            pattern
        };
        if path.call_method1("match", (&rule,))?.is_truthy()?
            || glob.call1((&raw, &rule))?.is_truthy()?
        {
            return Ok(true);
        }
        if recursive {
            for parent in path.getattr("parents")?.try_iter()? {
                let parent = parent?;
                let name = parent.call_method0("as_posix")?;
                if !name.eq(".")?
                    && (parent.call_method1("match", (&rule,))?.is_truthy()?
                        || glob.call1((&name, &rule))?.is_truthy()?)
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn reason(
    relative: &Obj<'_>,
    include_hidden: bool,
    patterns: &Bound<'_, PyList>,
    directory: bool,
) -> PyResult<(Option<&'static str>, Vec<String>)> {
    let parts = relative
        .getattr("parts")?
        .cast_into::<PyTuple>()?
        .iter()
        .map(|p| Ok(p.cast::<PyString>()?.to_string_lossy().to_lowercase()))
        .collect::<PyResult<Vec<_>>>()?;
    let directories = if directory {
        &parts[..]
    } else {
        &parts[..parts.len().saturating_sub(1)]
    };
    let found = if parts.iter().any(|s| s == ".git") {
        Some("git_metadata")
    } else if directories.iter().any(|p| EXCLUDED.contains(&p.as_str())) {
        Some("dependency_or_build_output")
    } else if !include_hidden && parts.iter().any(|s| s.starts_with('.')) {
        Some("hidden")
    } else if user_patterns(relative, patterns)? {
        Some("user_pattern")
    } else {
        None
    };
    Ok((found, parts))
}

#[pyfunction(signature=(relative,*,include_hidden,patterns))]
fn _pruned_directory_reason(
    relative: &Obj<'_>,
    include_hidden: bool,
    patterns: &Bound<'_, PyList>,
) -> PyResult<Option<&'static str>> {
    Ok(reason(relative, include_hidden, patterns, true)?.0)
}

#[pyfunction(signature=(relative,*,include_hidden,include_sensitive,include_archives,patterns))]
fn _exclusion_reason(
    relative: &Obj<'_>,
    include_hidden: bool,
    include_sensitive: bool,
    include_archives: bool,
    patterns: &Bound<'_, PyList>,
) -> PyResult<Option<&'static str>> {
    let (found, parts) = reason(relative, include_hidden, patterns, false)?;
    if found.is_some() {
        return Ok(found);
    }
    if !include_sensitive && sensitive(&parts) {
        return Ok(Some("sensitive_filename"));
    }
    if !include_archives
        && parts
            .last()
            .is_some_and(|name| ARCHIVES.iter().any(|suffix| name.ends_with(suffix)))
    {
        return Ok(Some("nested_archive"));
    }
    Ok(None)
}

#[pyfunction]
fn _git_relative_path<'p>(raw: &Obj<'p>, relative_source: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let py = raw.py();
    let name = py.import("os")?.call_method1("fsdecode", (raw,))?;
    let path = py.import("pathlib")?.call_method1("Path", (name,))?;
    let relative = match path.call_method1("relative_to", (relative_source,)) {
        Err(e) if e.is_instance_of::<PyValueError>(py) => return Ok(None),
        other => other?,
    };
    if relative.call_method0("is_absolute")?.is_truthy()?
        || relative.getattr("parts")?.contains("..")?
    {
        return Err(cloud_error(py, "Git returned an unsafe source path.")?);
    }
    Ok(Some(relative))
}

fn pretty(py: Python<'_>, n: usize) -> PyResult<String> {
    py.import("builtins")?
        .call_method1("format", (n, ","))?
        .extract()
}

#[pyfunction]
fn _check_candidate_limit(py: Python<'_>, count: usize) -> PyResult<()> {
    let max = source_module(py)?
        .getattr("MAX_CANDIDATE_PATHS")?
        .extract()?;
    if count > max {
        return Err(cloud_error(py,&format!("source enumeration exceeded {} paths before filtering; narrow --source or add directory exclusions.",pretty(py,max)?))?);
    }
    Ok(())
}

#[pyfunction]
fn _validate_patterns(patterns: &Bound<'_, PyList>) -> PyResult<()> {
    let py = patterns.py();
    let module = source_module(py)?;
    let max = module.getattr("MAX_IGNORE_PATTERNS")?.extract()?;
    if patterns.len() > max {
        return Err(cloud_error(
            py,
            &format!(
                "source upload accepts at most {} exclusion patterns.",
                pretty(py, max)?
            ),
        )?);
    }
    let length = module.getattr("MAX_IGNORE_PATTERN_CHARS")?.extract()?;
    for pattern in patterns.iter() {
        if pattern.len()? > length {
            return Err(cloud_error(
                py,
                &format!(
                    "source exclusion patterns must be at most {} characters each.",
                    pretty(py, length)?
                ),
            )?);
        }
        if pattern.contains("\0")? {
            return Err(cloud_error(
                py,
                "source exclusion patterns cannot contain NUL bytes.",
            )?);
        }
    }
    Ok(())
}

#[pyfunction]
fn _load_ignore_patterns<'p>(source: &Obj<'p>) -> PyResult<Bound<'p, PyList>> {
    let py = source.py();
    let module = source_module(py)?;
    let path = source.call_method1("joinpath", (".strixignore",))?;
    let raw = module.call_method1("_read_ignore_file", (&path,))?;
    let patterns = PyList::empty(py);
    if raw.is_none() {
        return Ok(patterns);
    }
    let max_bytes = module.getattr("MAX_IGNORE_BYTES")?.extract()?;
    if raw.len()? > max_bytes {
        return Err(cloud_error(
            py,
            &format!(
                "{path} is larger than the {}-byte limit.",
                pretty(py, max_bytes)?
            ),
        )?);
    }
    let decoded = match raw.call_method1("decode", ("utf-8",)) {
        Err(e) if e.is_instance_of::<pyo3::exceptions::PyUnicodeDecodeError>(py) => {
            let error = cloud_error(py, &format!("{path} must be UTF-8 text."))?;
            error.set_cause(py, Some(e));
            return Err(error);
        }
        result => result?,
    };
    let max = module.getattr("MAX_IGNORE_PATTERNS")?.extract()?;
    for (index, line) in decoded.call_method0("splitlines")?.try_iter()?.enumerate() {
        let value = line?.call_method0("strip")?;
        if !value.is_truthy()? || value.call_method1("startswith", ("#",))?.is_truthy()? {
            continue;
        }
        if value.call_method1("startswith", ("!",))?.is_truthy()? {
            return Err(cloud_error(
                py,
                &format!(
                    "{path}:{}: negated patterns are not supported; use exclude-only globs.",
                    index + 1
                ),
            )?);
        }
        patterns.append(value)?;
        if patterns.len() > max {
            return Err(cloud_error(
                py,
                &format!(
                    "{path} contains more than {} exclusion patterns.",
                    pretty(py, max)?
                ),
            )?);
        }
    }
    Ok(patterns)
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(
        m,
        _archive_name,
        _read_ignore_file,
        _has_archive_magic,
        _manifest_summary,
        _archive_too_large_error,
        _exclusion_reason,
        _pruned_directory_reason,
        _git_relative_path,
        _check_candidate_limit,
        _validate_patterns,
        _load_ignore_patterns
    )
}

// Use the host's file descriptors so path encoding, Windows binary mode,
// O_NOFOLLOW and O_NONBLOCK follow the same rules as the rest of the CLI.
fn read_regular<'p>(path: &Obj<'p>, limit: usize) -> PyResult<Option<Bound<'p, PyBytes>>> {
    let py = path.py();
    let os = py.import("os")?;
    let mut flags = os.getattr("O_RDONLY")?.extract::<i32>()?;
    for name in ["O_NOFOLLOW", "O_NONBLOCK"] {
        if os.hasattr(name)? {
            flags |= os.getattr(name)?.extract::<i32>()?;
        }
    }
    let io_error = |action: &str, err: PyErr| -> PyResult<PyErr> {
        if !err.is_instance_of::<PyOSError>(py) {
            return Ok(err);
        }
        let message = format!("could not {action} {path}: {}", err.value(py));
        let error = cloud_error(py, &message)?;
        error.set_cause(py, Some(err));
        Ok(error)
    };
    let fd = match os.call_method1("open", (path, flags)) {
        Ok(fd) => fd,
        Err(e) if e.is_instance_of::<PyFileNotFoundError>(py) => return Ok(None),
        Err(e) => return Err(io_error("read", e)?),
    };
    // The descriptor remains ours until fdopen succeeds.
    let open = || -> PyResult<Obj<'p>> {
        let info = match os.call_method1("fstat", (&fd,)) {
            Ok(info) => info,
            Err(e) => return Err(io_error("inspect", e)?),
        };
        if !py
            .import("stat")?
            .call_method1("S_ISREG", (info.getattr("st_mode")?,))?
            .is_truthy()?
        {
            return Err(cloud_error(py, &format!("{path} must be a regular file."))?);
        }
        match os.call_method1("fdopen", (&fd, "rb")) {
            Ok(stream) => Ok(stream),
            Err(e) => Err(io_error("read", e)?),
        }
    };
    let stream = match open() {
        Ok(stream) => stream,
        Err(e) => {
            os.call_method1("close", (fd,))?;
            return Err(e);
        }
    };
    let result = stream.call_method1("read", (limit,));
    stream.call_method0("close")?;
    match result {
        Ok(data) => Ok(Some(data.cast_into::<PyBytes>()?)),
        Err(e) => Err(io_error("read", e)?),
    }
}

#[pyfunction]
fn _read_ignore_file<'p>(path: &Obj<'p>) -> PyResult<Option<Bound<'p, PyBytes>>> {
    let max = source_module(path.py())?
        .getattr("MAX_IGNORE_BYTES")?
        .extract::<usize>()?;
    read_regular(path, max.saturating_add(1))
}

#[pyfunction]
fn _has_archive_magic(path: &Obj<'_>) -> PyResult<bool> {
    let py = path.py();
    match read_regular(path, 512) {
        Ok(data) => Ok(data.is_some_and(|header| _archive_header(header.as_bytes()))),
        Err(e)
            if e.is_instance_of::<PyOSError>(py)
                || e.is_instance(py, &http(py)?.getattr("CloudError")?) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[pyfunction(signature=(manifest,*,show_files,archive_bytes=None,archive_sha256=None))]
fn _manifest_summary<'p>(
    manifest: &Obj<'p>,
    show_files: bool,
    archive_bytes: Option<u64>,
    archive_sha256: Option<&str>,
) -> PyResult<Map<'p>> {
    let py = manifest.py();
    let builtins = py.import("builtins")?;
    let excluded = manifest.getattr("excluded")?;
    let files = manifest.getattr("files")?;
    let counts = builtins.call_method1("sorted", (excluded.call_method0("items")?,))?;
    let summary = kw!(py,
        "source"=>manifest.getattr("source")?.str()?,
        "file_count"=>files.len()?,
        "uncompressed_bytes"=>manifest.getattr("total_bytes")?,
        "excluded_count"=>builtins.call_method1("sum",(excluded.call_method0("values")?,))?,
        "excluded_by_reason"=>builtins.call_method1("dict",(counts,))?
    );
    for key in ["include_hidden", "include_sensitive", "include_archives"] {
        summary.set_item(key, manifest.getattr(key)?)?;
    }
    if let Some(bytes) = archive_bytes {
        summary.set_item("archive_bytes", bytes)?;
    }
    if let Some(digest) = archive_sha256 {
        summary.set_item("archive_sha256", digest)?;
    }
    if show_files {
        let names = PyList::empty(py);
        for item in files.try_iter()? {
            names.append(item?.getattr("archive_name")?)?;
        }
        summary.set_item("files", names)?;
    }
    Ok(summary)
}

#[pyfunction]
fn _archive_too_large_error<'p>(manifest: &Obj<'p>, archive_bytes: u64) -> PyResult<Obj<'p>> {
    let py = manifest.py();
    let module = source_module(py)?;
    let format = py
        .import("strix.interface.display")?
        .getattr("_format_mib")?;
    let max = module.getattr("MAX_ARCHIVE_BYTES")?;
    let count = module.getattr("_LARGEST_FILES_SHOWN")?.extract::<usize>()?;
    let mut sizes = Vec::new();
    for item in manifest.getattr("files")?.try_iter()? {
        let item = item?;
        sizes.push((item.getattr("size")?.extract::<u64>()?, item));
    }
    sizes.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
    let mut names = Vec::new();
    for (size, item) in sizes.into_iter().take(count) {
        let name = item.getattr("archive_name")?;
        let mib = format.call1((size,))?;
        names.push(format!("{name} ({mib})"));
    }
    let message = format!(
        "the source archive is {}, larger than the {} upload limit. Largest files: {}.",
        format.call1((archive_bytes,))?,
        format.call1((max,))?,
        names.join(", ")
    );
    let options = kw!(py,"next_step"=>"Add --exclude patterns for large files or directories, or point --source at a smaller directory. Run with --dry-run --show-files to review the selection.");
    http(py)?.call_method("CloudError", (message,), Some(&options))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_and_nested_archive_defaults() {
        for name in [
            "credentials.json",
            "id_ed25519",
            "secrets.dev",
            ".env.dev",
            "server.key",
            "cert.p12",
        ] {
            assert!(sensitive(&[name.to_owned()]), "{name}");
        }
        for suffix in PRIVATE_PATHS {
            let mut parts = vec!["project".to_string()];
            parts.extend(suffix.iter().map(|part| part.to_string()));
            assert!(sensitive(&parts));
        }
        assert!(!sensitive(&["app".into(), "config".into()]));
        for signature in MAGIC {
            assert!(_archive_header(signature));
        }
        let mut tar = [0; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert!(_archive_header(&tar));
        assert!(!_archive_header(&tar[..261]));
        assert!(!_archive_header(b"plain text"));
    }

    #[test]
    fn directory_and_file_exclusions_keep_their_precedence() -> PyResult<()> {
        Python::attach(|py| {
            let paths = py.import("pathlib")?;
            let patterns = PyList::new(py, ["private/", "docs/*.txt"])?;
            for (name, expected) in [
                ("private/.git/config", Some("git_metadata")),
                ("private/target/.env", Some("dependency_or_build_output")),
                ("private/.env", Some("hidden")),
                ("private/subfolder/keys.pem", Some("user_pattern")),
                ("docs/file.txt", Some("user_pattern")),
                ("private.txt", None),
                ("build", None),
                ("abc/Secrets.zip", Some("sensitive_filename")),
                ("abc/example.TAR.GZ", Some("nested_archive")),
            ] {
                let path = paths.call_method1("Path", (name,))?;
                assert_eq!(
                    _exclusion_reason(&path, false, false, false, &patterns)?,
                    expected,
                    "{name}"
                );
            }
            let dir = paths.call_method1("Path", ("build",))?;
            assert_eq!(
                _pruned_directory_reason(&dir, true, &patterns)?,
                Some("dependency_or_build_output")
            );
            let path = paths.call_method1("Path", (".aws/credentials",))?;
            assert_eq!(
                _exclusion_reason(&path, true, false, true, &patterns)?,
                Some("sensitive_filename")
            );
            assert_eq!(_exclusion_reason(&path, true, true, true, &patterns)?, None);
            Ok(())
        })
    }

    #[test]
    fn manifest_file_names_require_an_explicit_preview() -> PyResult<()> {
        Python::attach(|py| {
            let ns = py.import("types")?.getattr("SimpleNamespace")?;
            let item = ns.call0()?;
            item.setattr("archive_name", "local.txt")?;
            let manifest = ns.call0()?;
            manifest.setattr("source", "review")?;
            manifest.setattr("total_bytes", 42)?;
            manifest.setattr("files", (item,))?;
            manifest.setattr("excluded", kw!(py,"hidden"=>2,"git_metadata"=>1))?;
            for name in ["include_hidden", "include_sensitive", "include_archives"] {
                manifest.setattr(name, false)?;
            }
            let summary = _manifest_summary(&manifest, false, None, None)?;
            assert!(!summary.contains("files")?);
            assert!(!summary.contains("archive_sha256")?);
            assert!(summary.get_item("excluded_count")?.unwrap().eq(3)?);
            let full = _manifest_summary(&manifest, true, Some(13), Some("fixture"))?;
            assert!(full
                .get_item("files")?
                .unwrap()
                .get_item(0)?
                .eq("local.txt")?);
            assert!(full.get_item("archive_bytes")?.unwrap().eq(13)?);
            Ok(())
        })
    }
}
