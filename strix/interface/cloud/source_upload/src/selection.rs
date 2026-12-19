use super::*;
use pyo3::types::PyIterator;

struct Review<'p> {
    module: Module<'p>,
    source: Obj<'p>,
    options: Map<'p>,
    prune: Map<'p>,
    selected: Bound<'p, PyList>,
    excluded: Obj<'p>,
    count: usize,
    total: u64,
}

impl<'p> Review<'p> {
    fn skip(&self, reason: &str) -> PyResult<()> {
        let count = self.excluded.get_item(reason)?.extract::<usize>()?;
        self.excluded.set_item(reason, count + 1)
    }

    fn count_candidate(&mut self) -> PyResult<()> {
        self.count += 1;
        self.module
            .call_method1("_check_candidate_limit", (self.count,))?;
        Ok(())
    }

    fn inspect(&mut self, relative: &Obj<'p>) -> PyResult<()> {
        let m = &self.module;
        let py = m.py();
        let reason = m.call_method("_exclusion_reason", (relative,), Some(&self.options))?;
        if !reason.is_none() {
            return self.skip(reason.extract()?);
        }
        let path = self.source.call_method1("joinpath", (relative,))?;
        let info = match path.call_method0("lstat") {
            Err(e) if e.is_instance_of::<PyOSError>(py) => return self.skip("unreadable"),
            value => value?,
        };
        if !py
            .import("stat")?
            .call_method1("S_ISREG", (info.getattr("st_mode")?,))?
            .is_truthy()?
        {
            return self.skip("symlink_or_non_file");
        }
        let name = relative.call_method0("as_posix")?;
        let info = match m.call_method1("_selection_stat", (&path, info, &name)) {
            Ok(v) => v,
            Err(e) => return Err(failed(py, &format!("could not inspect {name}"), e)?),
        };
        if !self
            .options
            .as_any()
            .get_item("include_archives")?
            .is_truthy()?
            && m.call_method1("_has_archive_magic", (&path,))?
                .is_truthy()?
        {
            return self.skip("nested_archive");
        }
        let size = info.getattr("st_size")?.extract::<u64>()?;
        if size > m.getattr("MAX_FILE_BYTES")?.extract::<u64>()? {
            return Err(cloud_error(
                py,
                &format!("{name} is larger than the 25 MB per-file limit; exclude it explicitly."),
            )?);
        }
        let file = m.call_method1(
            "SelectedFile",
            (
                path,
                name,
                size,
                info.getattr("st_dev")?,
                info.getattr("st_ino")?,
                info.getattr("st_mtime_ns")?,
                info.getattr("st_ctime_ns")?,
            ),
        )?;
        self.selected.append(file)?;
        self.total += size;
        let max = m.getattr("MAX_FILES")?;
        if self.selected.len() > max.extract::<usize>()? {
            let limit = py.import("builtins")?.call_method1("format", (max, ","))?;
            return Err(cloud_error(
                py,
                &format!(
                    "source contains more than {limit} files; narrow --source or add exclusions."
                ),
            )?);
        }
        if self.total > m.getattr("MAX_TOTAL_BYTES")?.extract::<u64>()? {
            return Err(cloud_error(py,"selected source is larger than the 250 MB expanded-size limit; narrow --source or add --exclude patterns.")?);
        }
        Ok(())
    }

    fn walk(&mut self) -> PyResult<()> {
        let py = self.module.py();
        let scan = py.import("os")?.getattr("scandir")?;
        let mut stack = vec![Directory::open(&scan, &self.source)?];
        while let Some(directory) = stack.last_mut() {
            let Some(entry) = directory.0.next() else {
                stack.pop();
                continue;
            };
            let entry = entry?;
            self.count_candidate()?;
            let path = self
                .module
                .call_method1("Path", (entry.getattr("path")?,))?;
            let relative = path.call_method1("relative_to", (&self.source,))?;
            let kind = entry
                .call_method("is_dir", (), Some(&kw!(py,"follow_symlinks"=>false)))
                .and_then(|dir| {
                    Ok((
                        dir.is_truthy()?,
                        entry.call_method0("is_symlink")?.is_truthy()?,
                    ))
                });
            match kind {
                Err(e) if e.is_instance_of::<PyOSError>(py) => self.skip("unreadable")?,
                Err(e) => return Err(e),
                Ok((true, _)) => {
                    let reason = self.module.call_method(
                        "_pruned_directory_reason",
                        (&relative,),
                        Some(&self.prune),
                    )?;
                    if !reason.is_none() {
                        self.skip(reason.extract()?)?;
                        continue;
                    }
                    match Directory::open(&scan, &path) {
                        Err(e) if e.is_instance_of::<PyOSError>(py) => self.skip("unreadable")?,
                        other => stack.push(other?),
                    }
                }
                Ok((false, true)) => self.skip("symlink_or_non_file")?,
                Ok((false, false)) => self.inspect(&relative)?,
            }
        }
        Ok(())
    }

    fn git_files(&mut self, git: &Obj<'p>, root: &Obj<'p>) -> PyResult<()> {
        let py = self.module.py();
        let relative = self.source.call_method1("relative_to", (root,))?;
        let cmd = PyList::empty(py);
        cmd.append(git)?;
        cmd.append("-C")?;
        cmd.append(root)?;
        for arg in [
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
        ] {
            cmd.append(arg)?;
        }
        if !relative.getattr("parts")?.is_empty()? {
            cmd.append(relative.call_method0("as_posix")?)?;
        }
        let process = py.import("subprocess")?;
        let opts = kw!(py,"stdout"=>process.getattr("PIPE")?,"stderr"=>process.getattr("DEVNULL")?);
        let child = match process.call_method("Popen", (cmd,), Some(&opts)) {
            Ok(child) => child,
            Err(e) => return Err(failed(py, "could not enumerate Git source files", e)?),
        };
        let output = child.getattr("stdout")?;
        let result = self.read_git(&output, &relative);
        let closed = output.call_method0("close");
        if (result.is_err() || closed.is_err()) && child.call_method0("poll")?.is_none() {
            child.call_method0("terminate")?;
            if let Err(e) = child.call_method1("wait", (1,)) {
                if !e.is_instance(py, &process.getattr("TimeoutExpired")?) {
                    return Err(e);
                }
                child.call_method0("kill")?;
            }
        }
        let status = child.call_method0("wait")?;
        closed?;
        result?;
        if !status.eq(0)? {
            return Err(cloud_error(
                py,
                "Git could not enumerate the source directory.",
            )?);
        }
        Ok(())
    }

    // Keep only the partial NUL-delimited path between reads.
    fn read_git(&mut self, stream: &Obj<'p>, relative: &Obj<'p>) -> PyResult<()> {
        let py = stream.py();
        let mut pending = Vec::new();
        loop {
            let bytes = stream.call_method1("read", (64 * 1024,))?;
            let chunk = bytes.cast::<PyBytes>()?.as_bytes();
            if chunk.is_empty() {
                break;
            }
            for part in chunk.split_inclusive(|b| *b == 0) {
                if let Some(end) = part.strip_suffix(&[0]) {
                    pending.extend_from_slice(end);
                    let name = self.module.call_method1(
                        "_git_relative_path",
                        (PyBytes::new(py, &pending), relative),
                    )?;
                    pending.clear();
                    if !name.is_none() {
                        self.count_candidate()?;
                        self.inspect(&name)?;
                    }
                } else {
                    pending.extend_from_slice(part);
                }
            }
        }
        if !pending.is_empty() {
            return Err(cloud_error(
                py,
                "Git returned a malformed source file manifest.",
            )?);
        }
        Ok(())
    }
}

// Closing the stack on early exit matters for large directories and failed reviews.
struct Directory<'p>(Bound<'p, PyIterator>);
impl<'p> Directory<'p> {
    fn open(scan: &Obj<'p>, path: &Obj<'p>) -> PyResult<Self> {
        Ok(Self(scan.call1((path,))?.try_iter()?))
    }
}
impl Drop for Directory<'_> {
    fn drop(&mut self) {
        let _ = self.0.call_method0("close");
    }
}

#[pyfunction]
fn _git_root<'p>(source: &Obj<'p>) -> PyResult<Option<Obj<'p>>> {
    let py = source.py();
    let git = py.import("shutil")?.call_method1("which", ("git",))?;
    if git.is_none() {
        return Ok(None);
    }
    let options = kw!(py,"check"=>false,"capture_output"=>true,"text"=>true);
    let cmd = (git, "-C", source, "rev-parse", "--show-toplevel");
    let result = py
        .import("subprocess")?
        .call_method("run", (cmd,), Some(&options))?;
    if !result.getattr("returncode")?.eq(0)? {
        return Ok(None);
    }
    let root = result.getattr("stdout")?.call_method0("strip")?;
    match py
        .import("pathlib")?
        .call_method1("Path", (root,))?
        .call_method0("resolve")
    {
        Err(e) if e.is_instance_of::<PyOSError>(py) => Ok(None),
        value => Ok(Some(value?)),
    }
}

#[pyfunction(pass_module,signature=(source,*,include_hidden=false,include_sensitive=false,include_archives=false,exclude=None))]
fn select_source<'p>(
    m: &Module<'p>,
    source: &Obj<'p>,
    include_hidden: bool,
    include_sensitive: bool,
    include_archives: bool,
    exclude: Option<Obj<'p>>,
) -> PyResult<Obj<'p>> {
    let py = m.py();
    let patterns = m.call_method1("_load_ignore_patterns", (source,))?;
    if let Some(extra) = exclude {
        patterns.call_method1("extend", (extra,))?;
    }
    m.call_method1("_validate_patterns", (&patterns,))?;
    let prune = kw!(py,"include_hidden"=>include_hidden,"patterns"=>patterns);
    let options = prune.copy()?;
    options.set_item("include_sensitive", include_sensitive)?;
    options.set_item("include_archives", include_archives)?;
    let mut review = Review {
        module: m.clone(),
        source: source.clone(),
        options,
        prune,
        selected: PyList::empty(py),
        excluded: m.call_method0("Counter")?,
        count: 0,
        total: 0,
    };
    let root = m.call_method1("_git_root", (source,))?;
    let git = py.import("shutil")?.call_method1("which", ("git",))?;
    if !root.is_none() && !git.is_none() {
        review.git_files(&git, &root)?;
    } else if let Err(e) = review.walk() {
        return Err(failed(
            py,
            &format!("could not enumerate source directory {source}"),
            e,
        )?);
    }
    let key = py
        .import("operator")?
        .call_method1("attrgetter", ("archive_name",))?;
    review
        .selected
        .call_method("sort", (), Some(&kw!(py,"key"=>key)))?;
    m.call_method1(
        "SourceManifest",
        (
            source,
            review.selected.to_tuple(),
            review.excluded,
            include_hidden,
            include_sensitive,
            include_archives,
        ),
    )
}

pub(super) fn register(m: &Module<'_>) -> PyResult<()> {
    export!(m, _git_root, select_source)
}
